(ns hfn.flightdeck
  "c-flightdeck for Babashka and JVM Clojure: the FlightDeck deck cipher and
   Deck-BO sessions. A learning POC, NOT for real data.

   This namespace is the boundary to C, which trusts every pointer and length,
   and which stops the whole process with abort() on a call its header rules
   out. So everything is checked here first, and errors are ex-info with a
   :type.

   - Structures and derived keys hold key material: they live in libsodium's
     guarded memory (sodium_malloc), as Native objects. Release them with
     destroy!.
   - Inputs are byte arrays, nacljc secrets (read in place) or Native keys.
     Byte arrays pass through scratch memory that is wiped after the call.
   - A structure is mutable: every ...! call moves it forward. Never use one
     from two threads at the same time, nor destroy it while it is in use."
  (:require [babashka.ffi :as ffi]
            [nacljc.core :as na])
  (:import [java.lang AutoCloseable]))

;; ---------------------------------------------------------------------------
;; C functions. Private: they trust every length.
;; ---------------------------------------------------------------------------

(def ^:private lib
  (let [path (or (System/getProperty "hfn.libflightdeck")
                 (System/getenv "HFN_LIBFLIGHTDECK")
                 (str "build/libflightdeck."
                      (if (re-find #"(?i)mac" (System/getProperty "os.name")) "dylib" "so")))
        file (.getAbsolutePath (java.io.File. ^String path))]
    (when-not (.exists (java.io.File. file))
      (throw (ex-info (str "hfn: " file " not found. Run `make flightdeck-shared` in the project"
                           " directory, or set HFN_LIBFLIGHTDECK.")
                      {:type ::library-not-found :path file})))
    (ffi/load-library file)))

(def ^:private sodium
  "The libsodium that nacljc loaded and initialised, never a second copy."
  @#'na/lib)

(ffi/defcfn ^:private -implementation {:library lib} "flightdeck_implementation" [] :string)
(ffi/defcfn ^:private -key-len-max {:library lib} "flightdeck_key_len_max" [:int] :size_t)
(ffi/defcfn ^:private -sizeof-deck {:library lib} "hfn_sizeof_flightdeck" [] :size_t)
(ffi/defcfn ^:private -sizeof-bo {:library lib} "hfn_sizeof_flightdeck_bo" [] :size_t)
;; (deck, variant, key, key_len)
(ffi/defcfn ^:private -init {:library lib} "flightdeck_init"
  [:pointer :int :pointer :size_t] :void)
;; (deck, out, out_len, in, in_len, trailer)
(ffi/defcfn ^:private -duplex {:library lib} "flightdeck_duplex"
  [:pointer :pointer :size_t :pointer :size_t :uint] :void)
;; (bo, variant, tag_len, key, key_len)
(ffi/defcfn ^:private -bo-init {:library lib} "flightdeck_bo_init"
  [:pointer :int :size_t :pointer :size_t] :void)
;; (bo, c, tag, m, m_len, ad, ad_len)
(ffi/defcfn ^:private -bo-encrypt {:library lib} "flightdeck_bo_encrypt"
  [:pointer :pointer :pointer :pointer :size_t :pointer :size_t] :void)
;; (bo, m, c, c_len, tag, ad, ad_len)
(ffi/defcfn ^:private -bo-decrypt {:library lib} "flightdeck_bo_decrypt"
  [:pointer :pointer :pointer :size_t :pointer :pointer :size_t] :int)
(ffi/defcfn ^:private -bo-absorb {:library lib} "flightdeck_bo_absorb"
  [:pointer :pointer :size_t] :void)

(ffi/defcfn ^:private -malloc {:library sodium} "sodium_malloc" [:size_t] :pointer)
(ffi/defcfn ^:private -free {:library sodium} "sodium_free" [:pointer] :void)
(ffi/defcfn ^:private -memzero {:library sodium} "sodium_memzero" [:pointer :size_t] :void)

(def ^:private turboshake128 0)
(def ^:private max-key-bytes (-key-len-max turboshake128))

(def tag-bytes
  "Deck-BO tag size: twice the security level, so tags also commit."
  32)

(defn implementation
  "The backend c-flightdeck uses on this machine, e.g. \"neon-sha3\". Pure."
  []
  (-implementation))

;; ---------------------------------------------------------------------------
;; Native memory that holds key material
;; ---------------------------------------------------------------------------

;; kind is :deck, :bo or :key. alive is an atom, shared with every slice.
;; Using ptr after destroy! crashes the process: go through native-ptr.
(deftype Native [ptr n kind alive]
  Object
  (toString [_] (str "#hfn/native{:kind " kind " :bytes " n "}")))

(defmethod print-method Native [x ^java.io.Writer w] (.write w (str x)))

(defn- fail [type msg data]
  (throw (ex-info (str "hfn: " msg) (assoc data :type type))))

(defn- native-ptr
  "The pointer of x, checked to be a live Native of the given kind."
  [x kind]
  (when-not (and (instance? Native x) (= kind (.-kind ^Native x)))
    (fail ::bad-input (str "expected a native " (name kind)) {:expected kind}))
  (when-not @(.-alive ^Native x)
    (fail ::destroyed (str "this " (name kind) " was destroyed") {:kind kind}))
  (.-ptr ^Native x))

(defn- guarded
  "n bytes of guarded memory."
  [n kind]
  (let [p (-malloc n)]
    (when (ffi/null? p) (fail ::out-of-memory "sodium_malloc failed" {:bytes n}))
    (->Native (ffi/reinterpret p n) n kind (atom true))))

(defn destroy!
  "Zero and free x (sodium_free); its slices become unusable too. nil, or
   destroying twice, is a no-op."
  [x]
  (when x
    (when-not (instance? Native x) (fail ::bad-input "expected a native object" {}))
    (when (compare-and-set! (.-alive ^Native x) true false)
      (-free (.-ptr ^Native x))))
  nil)

(defn- building
  "Run (f x) on a new Native x and return x; free it if f throws."
  [x f]
  (try (f x) x
       (catch Throwable t (destroy! x) (throw t))))

(defn key-halves
  "The two 32-byte halves of a 64-byte native key, as views of its memory:
   only the whole key is destroyed."
  [k]
  (let [p (native-ptr k :key)]
    (when-not (= 64 (.-n ^Native k)) (fail ::bad-length "expected a 64-byte key" {:actual (.-n ^Native k)}))
    (mapv #(->Native (ffi/slice p % 32) 32 :key-half (.-alive ^Native k)) [0 32])))

;; ---------------------------------------------------------------------------
;; Scratch memory and inputs
;; ---------------------------------------------------------------------------

(defn- call-with-scratch
  "Call (f alloc), where (alloc n) gives native memory that is wiped and
   released when f returns or throws."
  [f]
  (let [arena (ffi/confined-arena)
        live  (volatile! [])]
    (try
      (f (fn [n]
           (let [size (max 1 n)
                 p    (ffi/alloc arena size)]
             (vswap! live conj [p size])
             p)))
      (finally
        (doseq [[p size] @live] (-memzero p size))
        (.close ^AutoCloseable arena)))))

(defn- half? [x] (and (instance? Native x) (= :key-half (.-kind ^Native x))))

(defn- check-input
  "x if it is something C can read: a byte array, a nacljc secret or a
   native key. nil means empty."
  [x what]
  (when-not (or (nil? x) (bytes? x) (na/secret? x) (half? x))
    (fail ::bad-input (str what " must be a byte array, a secret or a native key") {:what what}))
  x)

(defn- input-length [x]
  (cond (nil? x)       0
        (bytes? x)     (alength ^bytes x)
        (na/secret? x) (na/secret-length x)
        :else          (.-n ^Native x)))

(defn- lend
  "Call (f pointer length) for input x (already checked)."
  [alloc x f]
  (let [n (input-length x)]
    (cond
      (zero? n)      (f ffi/null 0)
      (bytes? x)     (let [p (alloc n)] (ffi/write-array p :char x) (f p n))
      (na/secret? x) (na/call-with-secret-pointer x #(f % n))
      :else          (f (native-ptr x :key-half) n))))

(defn- check-key [k]
  (check-input k "key")
  (when (> (input-length k) max-key-bytes)
    (fail ::bad-length (str "a key is at most " max-key-bytes " bytes") {:actual (input-length k)})))

(defn- check-trailer [t]
  (when-not (and (int? t) (<= 1 t 31)) (fail ::bad-trailer "a trailer is an integer from 1 to 31" {})))

(defn- read-out [p n]
  (if (zero? n) (byte-array 0) (ffi/read-array p :char n)))

;; ---------------------------------------------------------------------------
;; The deck cipher
;; ---------------------------------------------------------------------------

(defn deck
  "A new TurboSHAKE128 deck cipher under key k, at most 160 bytes. With nil,
   an empty key, it is a hash. Release it with destroy!."
  [k]
  (check-key k)
  (building (guarded (-sizeof-deck) :deck)
            (fn [d]
              (call-with-scratch
               (fn [alloc]
                 (lend alloc k #(-init (native-ptr d :deck) turboshake128 %1 %2)))))))

(defn clone
  "A copy of deck d that goes its own way from here."
  [d]
  (let [p (native-ptr d :deck)
        n (.-n ^Native d)]
    (building (guarded n :deck) #(ffi/copy p (native-ptr % :deck) n))))

(defn- duplex* [d in trailer out-len out-ptr]
  (call-with-scratch
   (fn [alloc]
     (lend alloc in #(-duplex (native-ptr d :deck) out-ptr out-len %1 %2 trailer)))))

(defn absorb!
  "Absorb byte string `in` with a trailer (1 to 31), squeezing nothing."
  [d in trailer]
  (native-ptr d :deck)
  (check-input in "input")
  (check-trailer trailer)
  (duplex* d in trailer 0 ffi/null)
  nil)

(defn duplex!
  "Absorb `in` with a trailer, then squeeze n bytes, as a byte array."
  [d in trailer n]
  (native-ptr d :deck)
  (check-input in "input")
  (check-trailer trailer)
  (when-not (and (int? n) (<= 1 n Integer/MAX_VALUE)) (fail ::bad-length "output length must be positive" {}))
  (call-with-scratch
   (fn [alloc]
     (let [out (alloc n)]
       (duplex* d in trailer n out)
       (read-out out n)))))

(defn duplex-key!
  "Like duplex!, but squeeze 64 bytes straight into a new native key, which
   never touches the Clojure heap. See key-halves; release with destroy!."
  [d in trailer]
  (native-ptr d :deck)
  (check-input in "input")
  (check-trailer trailer)
  (building (guarded 64 :key) #(duplex* d in trailer 64 (native-ptr % :key))))

;; ---------------------------------------------------------------------------
;; Deck-BO sessions
;; ---------------------------------------------------------------------------

(defn bo
  "A new Deck-BO session under key k, with 32-byte tags. Release it with
   destroy!."
  [k]
  (check-key k)
  (building (guarded (-sizeof-bo) :bo)
            (fn [b]
              (call-with-scratch
               (fn [alloc]
                 (lend alloc k #(-bo-init (native-ptr b :bo) turboshake128 tag-bytes %1 %2)))))))

(defn bo-absorb!
  "Mix data into the session. Both sides must do it at the same point."
  [b data]
  (native-ptr b :bo)
  (check-input data "data")
  (call-with-scratch
   (fn [alloc] (lend alloc data #(-bo-absorb (native-ptr b :bo) %1 %2))))
  nil)

(defn encrypt!
  "Encrypt the session's next message: ciphertext, then a 32-byte tag."
  [b plaintext ad]
  (native-ptr b :bo)
  (check-input plaintext "plaintext")
  (check-input ad "associated data")
  (call-with-scratch
   (fn [alloc]
     (let [n   (input-length plaintext)
           out (alloc (+ n tag-bytes))]
       (lend alloc plaintext
             (fn [m m-len]
               (lend alloc ad
                     (fn [a a-len]
                       (-bo-encrypt (native-ptr b :bo) out (ffi/slice out n) m m-len a a-len)))))
       (read-out out (+ n tag-bytes))))))

(defn decrypt!
  "Decrypt the session's next message, as made by encrypt!. Throws
   ::auth-failed if the tag doesn't match, leaving the session as it was. C
   writes the plaintext before it checks the tag, so nothing is read back
   unless it returned 0."
  [b ciphertext ad]
  (native-ptr b :bo)
  (when-not (bytes? ciphertext) (fail ::bad-input "ciphertext must be a byte array" {}))
  (check-input ad "associated data")
  (let [n (- (alength ^bytes ciphertext) tag-bytes)]
    (when (neg? n) (fail ::auth-failed "shorter than a tag" {}))
    (call-with-scratch
     (fn [alloc]
       (let [m  (alloc n)
             rc (lend alloc ciphertext
                      (fn [c _]
                        (lend alloc ad
                              (fn [a a-len]
                                (-bo-decrypt (native-ptr b :bo) m c n (ffi/slice c n) a a-len)))))]
         (when-not (zero? rc) (fail ::auth-failed "authentication failed" {}))
         (read-out m n))))))
