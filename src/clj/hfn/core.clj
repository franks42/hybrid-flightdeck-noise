(ns hfn.core
  "The KKnoss handshake of DESIGN.md, in Clojure. A learning POC, NOT for real
   data.

     -> s
     <- s
     ...
     -> e, skem
     <- ekem, skem

   A port of src/hfn.c with the same function boundaries, so the two can be read
   side by side. X-Wing comes from nacljc and FlightDeck from hfn.flightdeck;
   the protocol itself is all here.

   A handshake and a session are mutable, like the C structures. Never use one
   from two threads at the same time. Any failure wipes the handshake: start
   again with a new one. A bad message throws ex-info, usually of :type
   :hfn.flightdeck/auth-failed; also ::too-short, or :nacljc.core/call-failed
   for the rare KEM ciphertext or key that X-Wing itself refuses."
  (:require [hfn.flightdeck :as fd]
            [nacljc.core :as na]))

(def protocol-name "HFN_KKnoss_XWing_FlightDeck_TurboSHAKE128_v0")

(def pk-bytes 1216)
(def ct-bytes 1120)
(def msg1-overhead (+ pk-bytes ct-bytes fd/tag-bytes))
(def msg2-overhead (+ ct-bytes ct-bytes fd/tag-bytes fd/tag-bytes))

(def ^:private trailers
  "Domain separation: a different trailer for every use of FlightDeck.
   15 is taken: the test vectors derive their randomness with it."
  {:protocol 3    ; the protocol name, absorbed first into h
   :premsg   5    ; the pre-message static keys
   :msg      7    ; bytes sent on the wire during the handshake
   :mixkey   9    ; a shared secret, absorbed under the chaining key
   :hash     11   ; reading h out of the transcript
   :split    13}) ; deriving the transport keys

(defn- fail [type msg]
  (throw (ex-info (str "hfn: " msg) {:type type})))

(defn- utf8 [^String s] (.getBytes s "UTF-8"))

(defn- concat-bytes [& arrays]
  (let [out (byte-array (reduce + (map count arrays)))]
    (reduce (fn [off a] (System/arraycopy a 0 out off (count a)) (+ off (count a)))
            0 arrays)
    out))

(defn- split-bytes
  "Cut bs into parts of the given lengths; the last part is what remains."
  [bs & lengths]
  (let [offsets (reductions + 0 lengths)]
    (mapv #(java.util.Arrays/copyOfRange ^bytes bs (int %1) (int %2))
          offsets (concat (rest offsets) [(alength ^bytes bs)]))))

(defmacro ^:private with-native
  "Like let for one native object, destroyed on the way out."
  [[sym init] & body]
  `(let [~sym ~init] (try ~@body (finally (fd/destroy! ~sym)))))

;; ---------------------------------------------------------------------------
;; SymmetricState: an atom of
;;   :transcript  a deck cipher with an empty key, i.e. the running hash. It
;;                absorbs only what the protocol makes public
;;   :ck, :k      the chaining key, and the key for encrypt-and-hash! (or nil)
;;   :keys        the native memory that ck and k are the halves of
;; ---------------------------------------------------------------------------

(defn- mix-hash! [sym data trailer]
  (fd/transcript-absorb! (:transcript @sym) data (trailers trailer)))

(defn- get-hash
  "h, read from a clone so that the transcript doesn't move."
  [sym]
  (with-native [copy (fd/transcript-clone (:transcript @sym))]
    (fd/transcript-squeeze! copy (:hash trailers) 32)))

(defn- wipe-symmetric! [sym]
  (let [[{:keys [transcript keys]} _] (reset-vals! sym nil)]
    (fd/destroy! transcript)
    (fd/destroy! keys)))

(defn- init-symmetric []
  (let [sym (atom {:transcript (fd/transcript)})]
    (mix-hash! sym (utf8 protocol-name) :protocol)
    (swap! sym assoc :ck (get-hash sym)) ; ck starts as h, as in Noise
    sym))

(defn- mix-key!
  "(ck, k) = FlightDeck(key = ck, input = shared secret)"
  [sym shared-secret]
  (let [old  (:keys @sym)
        keys (with-native [deck (fd/deck (:ck @sym))]
               (fd/duplex-key! deck shared-secret (:mixkey trailers)))
        [ck k] (fd/key-halves keys)]
    (swap! sym assoc :keys keys :ck ck :k k)
    (fd/destroy! old)))

(defn- encrypt-and-hash!
  "Deck-BO under k with h as associated data; in the clear before the first
   mix-key!. What goes on the wire is mixed into h."
  [sym plaintext]
  (let [out (if-let [k (:k @sym)]
              (with-native [bo (fd/bo k)]
                (fd/encrypt! bo plaintext (get-hash sym)))
              plaintext)]
    (mix-hash! sym out :msg)
    out))

(defn- decrypt-and-hash!
  "The reverse. A bad tag throws, before h changes."
  [sym in]
  (let [plaintext (if-let [k (:k @sym)]
                    (with-native [bo (fd/bo k)]
                      (fd/decrypt! bo in (get-hash sym)))
                    in)]
    (mix-hash! sym in :msg)
    plaintext))

;; ---------------------------------------------------------------------------
;; Randomness and KEM
;; ---------------------------------------------------------------------------

;; All of a handshake's randomness comes from these two functions. The vector
;; tests replace them; there is no option for it here, since a handshake with
;; repeated randomness is broken.

(defn- ephemeral-key
  "A new X-Wing secret key, which is a 32-byte seed."
  []
  (na/secret-random 32))

(defn- encapsulate [pk]
  (na/xwing-encapsulate pk))

(defn keypair
  "A new static key pair. :sk is a nacljc secret: release it with
   nacljc.core/secret-destroy!."
  []
  (let [sk (na/secret-random 32)]
    {:sk sk :pk (na/xwing-public-key sk)}))

;; ---------------------------------------------------------------------------
;; Handshake
;; ---------------------------------------------------------------------------

(defn- check-size [x n what]
  (when-not (and (bytes? x) (= n (alength ^bytes x)))
    (fail ::bad-input (str what " must be a byte array of " n " bytes"))))

(defn init
  "Start a handshake as :initiator or :responder. pk and sk are your own static
   keys, peer-pk the peer's static public key. sk is a nacljc secret or a
   32-byte array; it stays yours to destroy, after the handshake."
  [role {:keys [pk sk peer-pk]}]
  (when-not (#{:initiator :responder} role) (fail ::bad-input "role must be :initiator or :responder"))
  (check-size pk pk-bytes "pk")
  (check-size peer-pk pk-bytes "peer-pk")
  (when-not (and (na/secret? sk) (= 32 (na/secret-length sk))) (check-size sk 32 "sk"))
  (let [sym (init-symmetric)
        [initiator-pk responder-pk] (if (= role :initiator) [pk peer-pk] [peer-pk pk])]
    ;; Pre-messages: -> s, <- s. The initiator's key first, as in Noise.
    (mix-hash! sym initiator-pk :premsg)
    (mix-hash! sym responder-pk :premsg)
    (atom {:role role :step :start :sym sym
           :sk sk :peer-pk (aclone ^bytes peer-pk)})))

(defn- destroy-keys! [{:keys [sym e-sk]}]
  (when sym (wipe-symmetric! sym))
  (when e-sk (na/secret-destroy! e-sk)))

(defn wipe!
  "Destroy the handshake's keys. Every later call on it fails. If a step is
   running in another thread, that step fails and destroys them."
  [hs]
  (let [running? (comp #{:busy :wiping} :step)
        [old _]  (swap-vals! hs #(if (running? %) (assoc % :step :wiping) {:step :wiped}))]
    (when-not (running? old) (destroy-keys! old)))
  nil)

(defn- start-step!
  "Make the handshake :busy if (turn? state), so that no other call can use it.
   Returns the state before that, or throws."
  [hs turn? what]
  (let [ready?  #(and (not (#{:busy :wiping :wiped} (:step %))) (turn? %))
        [old _] (swap-vals! hs #(if (ready? %) (assoc % :step :busy) %))]
    (cond (ready? old)          old
          (= :busy (:step old)) (fail ::in-use "another call is using this handshake")
          :else                 (fail ::out-of-order what))))

(defn- end-wiped!
  "Wipe the handshake from within its running step."
  [hs]
  (destroy-keys! (first (reset-vals! hs {:step :wiped}))))

(defn- step!
  "Run (f state) if it is `role`'s turn at step `from`, then move to step `to`.
   Any failure wipes the handshake, except ::in-use: that is the fault of the
   second call, not of the one that is running."
  [hs role from to f]
  (let [state (try (start-step! hs #(= [role from] ((juxt :role :step) %))
                                (str "not the " (name role) "'s turn at step " (name from)))
                   (catch clojure.lang.ExceptionInfo e
                     (when (= ::out-of-order (:type (ex-data e))) (wipe! hs))
                     (throw e)))]
    (try
      (let [result  (f state)
            [old _] (swap-vals! hs #(if (= :busy (:step %)) (assoc % :step to) %))]
        (when-not (= :busy (:step old)) (fail ::out-of-order "the handshake was wiped during this step"))
        result)
      (catch Throwable t (end-wiped! hs) (throw t)))))

(defn- check-message [msg overhead]
  (when-not (bytes? msg) (fail ::bad-input "a message must be a byte array"))
  (when (< (alength ^bytes msg) overhead) (fail ::too-short "the message is too short")))

(defn- check-payload [payload]
  (when-not (bytes? payload) (fail ::bad-input "a payload must be a byte array")))

(defn write-message1!
  "-> e, skem, payload. Returns the message.
   The payload is encrypted but NOT authenticated as coming from the initiator,
   and message 1 can be replayed. The responder must not act on it before the
   initiator's first transport message has decrypted."
  [hs payload]
  (step! hs :initiator :start :message1
         (fn [{:keys [sym peer-pk]}]
           (check-payload payload)
           ;; e: a fresh key pair, sent in the clear and mixed into h
           (let [e-sk (ephemeral-key)
                 _    (swap! hs assoc :e-sk e-sk)
                 e-pk (na/xwing-public-key e-sk)
                 _    (mix-hash! sym e-pk :msg)
                 ;; skem: to the responder's static key. No k yet: in the clear
                 {:keys [ciphertext shared-secret]} (encapsulate peer-pk)]
             (na/with-secret [ss shared-secret]
               (let [skem (encrypt-and-hash! sym ciphertext)]
                 (mix-key! sym ss)
                 ;; payload: under a key that only the responder can derive
                 (concat-bytes e-pk skem (encrypt-and-hash! sym payload))))))))

(defn read-message1!
  "The responder's side of message 1. Returns the payload: see the warning at
   write-message1!."
  [hs msg]
  (step! hs :responder :start :message1
         (fn [{:keys [sym sk]}]
           (check-message msg msg1-overhead)
           (let [[e-pk skem payload] (split-bytes msg pk-bytes ct-bytes)]
             (swap! hs assoc :peer-e-pk e-pk)
             (mix-hash! sym e-pk :msg)
             (na/with-secret [ss (na/xwing-decapsulate sk (decrypt-and-hash! sym skem))]
               (mix-key! sym ss))
             (decrypt-and-hash! sym payload)))))

(defn write-message2!
  "<- ekem, skem, payload. Returns the message."
  [hs payload]
  (step! hs :responder :message1 :done
         (fn [{:keys [sym peer-pk peer-e-pk]}]
           (check-payload payload)
           (let [;; ekem: to the initiator's ephemeral key, in the clear
                 ekem (encapsulate peer-e-pk)
                 _    (na/with-secret [ss (:shared-secret ekem)]
                        (mix-hash! sym (:ciphertext ekem) :msg)
                        (mix-key! sym ss))
                 ;; skem: to the initiator's static key, encrypted, which hides
                 ;; whose key it is for
                 skem (encapsulate peer-pk)
                 enc-skem (na/with-secret [ss (:shared-secret skem)]
                            (let [c (encrypt-and-hash! sym (:ciphertext skem))]
                              (mix-key! sym ss)
                              c))]
             (concat-bytes (:ciphertext ekem) enc-skem (encrypt-and-hash! sym payload))))))

(defn read-message2!
  "The initiator's side of message 2. Returns the payload. Decrypting it proves
   that the responder holds its static secret key."
  [hs msg]
  (step! hs :initiator :message1 :done
         (fn [{:keys [sym sk e-sk]}]
           (check-message msg msg2-overhead)
           (let [[ekem skem payload] (split-bytes msg ct-bytes (+ ct-bytes fd/tag-bytes))]
             (mix-hash! sym ekem :msg)
             (na/with-secret [ss (na/xwing-decapsulate e-sk ekem)]
               (mix-key! sym ss))
             (na/with-secret [ss (na/xwing-decapsulate sk (decrypt-and-hash! sym skem))]
               (mix-key! sym ss))
             (decrypt-and-hash! sym payload)))))

(defn handshake-hash
  "The current handshake hash h, 32 bytes."
  [hs]
  (let [{:keys [step sym]} @hs]
    (case step
      (:wiping :wiped) (fail ::out-of-order "the handshake was wiped")
      :busy  (fail ::in-use "another call is using this handshake")
      (get-hash sym))))

;; ---------------------------------------------------------------------------
;; Transport: one Deck-BO session per direction
;; ---------------------------------------------------------------------------

(defn- transport-key-session
  "A Deck-BO session bound to the whole handshake transcript."
  [k h]
  (let [bo (fd/bo k)]
    (try (fd/bo-absorb! bo h) bo
         (catch Throwable t (fd/destroy! bo) (throw t)))))

(defn split!
  "After message 2: the transport session {:send :recv :h}. Wipes the handshake.
   Release the session with session-wipe!."
  [hs]
  (let [{:keys [role sym]} (start-step! hs #(= :done (:step %)) "the handshake isn't finished")]
    (try
      (with-native [keys (with-native [deck (fd/deck (:ck @sym))]
                           (fd/duplex-key! deck nil (:split trailers)))]
        (let [[i2r r2i]   (fd/key-halves keys)
              [send recv] (if (= role :initiator) [i2r r2i] [r2i i2r])
              h           (get-hash sym)
              send-bo     (transport-key-session send h)]
          (try {:send send-bo :recv (transport-key-session recv h) :h h}
               (catch Throwable t (fd/destroy! send-bo) (throw t)))))
      (finally (end-wiped! hs)))))

(defn session-encrypt!
  "Encrypt the next transport message: ciphertext, then a 32-byte tag."
  [session plaintext]
  (check-payload plaintext)
  (fd/encrypt! (:send session) plaintext nil))

(defn session-decrypt!
  "Decrypt the next transport message. A tampered, replayed or reordered one
   throws :hfn.flightdeck/auth-failed and leaves the session as it was."
  [session ciphertext]
  (fd/decrypt! (:recv session) ciphertext nil))

(defn session-wipe! [session]
  (fd/destroy! (:send session))
  (fd/destroy! (:recv session)))
