(ns hfn.sodium-test
  "A trial of hfn.bindgen on a second library: a few libsodium functions, bound
   from sodium.api.edn and sodium.rules.edn and compared with C that calls them
   natively (tests/sodium_driver.c). Not a replacement for nacljc."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hfn.bindgen :as bindgen]
            [hfn.test-util :refer [drivers error-type flip hex text unhex utf8]]
            [nacljc.core :as na]))

(defn- resource [path] (edn/read-string (slurp (io/resource path))))
(def ^:private api (resource "hfn/sodium.api.edn"))
(def ^:private rules (resource "hfn/sodium.rules.edn"))
(def ^:private b (bindgen/binding-from @#'na/lib api rules))

(def ^:private sha-256 (bindgen/operation b 'sha-256))
(def ^:private aead-encrypt (bindgen/operation b 'aead-encrypt))
(def ^:private aead-decrypt (bindgen/operation b 'aead-decrypt))
(def ^:private x25519 (bindgen/operation b 'x25519))
(def ^:private hkdf-expand (bindgen/operation b 'hkdf-expand))
(def ^:private ed25519-verify? (bindgen/operation b 'ed25519-verify?))
(def ^:private xwing-keypair (bindgen/operation b 'xwing-keypair))
(def ^:private xwing-encapsulate (bindgen/operation b 'xwing-encapsulate))
(def ^:private xwing-decapsulate (bindgen/operation b 'xwing-decapsulate))
(def ^:private destroy! (bindgen/operation b 'destroy!))

(defn- native
  "What the C driver prints for each command, one string per command."
  [commands]
  (let [arg (fn [x] (cond (not (bytes? x)) x, (zero? (count x)) "-", :else (hex x)))
        {:keys [exit out err]} (sh/sh (str drivers "/sodium_driver") :in (str/join (map #(str (str/join " " (map arg %)) "\n") commands)))]
    (is (= [0 ""] [exit err]))
    (str/split-lines out)))

(defn- secret-hash
  "How the driver shows a secret. Destroys it."
  [s]
  (try (hex (sha-256 s)) (finally (destroy! s))))

(defn- rand-bytes [] (na/random-bytes (rand-nth [0 1 31 32 63 64 65 1000 (rand-int 9000)])))

(deftest constants-come-from-the-library
  (is (= {:sha256 32 :aead-key 32 :aead-nonce 12 :aead-tag 16 :x25519-point 32 :x25519-key 32
          :hkdf-max 8160 :ed25519-sig 64 :ed25519-pk 32 :xwing-secret 32}
         (:constants b))))

(deftest random-calls-agree-with-c
  (let [r32   #(na/random-bytes 32)
        calls (vec (mapcat (fn [_]
                             [["sha-256" (rand-bytes)]
                              ["aead-encrypt" (r32) (na/random-bytes 12) (rand-bytes) (rand-bytes)]
                              ["x25519" (r32) (r32)]
                              ["hkdf-expand" (r32) (rand-bytes) (rand-nth [0 1 32 33 8160 (rand-int 8161)])]
                              ["xwing-keypair" (r32)]
                              ["xwing-decapsulate" (r32) (na/random-bytes 1120)]])
                           (range 25)))]
    (is (= (native calls)
           (map (fn [[op & args]]
                  (case op
                    "sha-256"           (hex (apply sha-256 args))
                    "aead-encrypt"      (hex (apply aead-encrypt args))
                    "x25519"            (secret-hash (apply x25519 args))
                    "hkdf-expand"       (hex (apply hkdf-expand args))
                    "xwing-keypair"     (let [{:keys [pk sk]} (apply xwing-keypair args)]
                                          (str (hex pk) " " (secret-hash sk)))
                    "xwing-decapsulate" (secret-hash (apply xwing-decapsulate args))))
                calls)))))

(deftest encapsulation-is-understood-by-c
  (let [seed (na/random-bytes 32)
        {:keys [pk sk]} (xwing-keypair seed)
        {:keys [ciphertext shared-secret]} (xwing-encapsulate pk)
        ours (xwing-decapsulate sk ciphertext)
        [theirs] (native [["xwing-decapsulate" seed ciphertext]])]
    (is (= theirs (secret-hash shared-secret) (secret-hash ours)))
    (destroy! sk)))

(deftest an-answer-is-not-a-failure
  (let [msg (utf8 "message")
        [pk sig] (map unhex (str/split (first (native [["sign" (na/random-bytes 32) msg]])) #" "))]
    (is (true? (ed25519-verify? pk msg sig)))
    (is (false? (ed25519-verify? pk (utf8 "other") sig)))
    (is (false? (ed25519-verify? pk msg (flip sig 3))))
    (is (false? (ed25519-verify? pk nil sig)) "empty message")))

(deftest failures-are-typed
  (let [k (na/random-bytes 32) n (na/random-bytes 12) c (aead-encrypt k n (utf8 "m") nil)]
    (is (= "m" (text (aead-decrypt k n c nil))))
    (is (= "" (text (aead-decrypt k n (aead-encrypt k n nil nil) nil))) "empty message")
    (is (= :hfn.sodium/auth-failed (error-type #(aead-decrypt k n (flip c 0) nil))))
    (is (= :hfn.sodium/auth-failed (error-type #(aead-decrypt k n (byte-array 15) nil))) "shorter than a tag")
    (testing "exact sizes, whether from the library or from the header"
      (is (= :hfn.sodium/bad-length (error-type #(aead-encrypt (byte-array 31) n nil nil))))
      (is (= :hfn.sodium/bad-length (error-type #(aead-encrypt nil n nil nil))))
      (is (= :hfn.sodium/bad-length (error-type #(xwing-encapsulate (byte-array 1217)))))
      (is (= :hfn.sodium/bad-length (error-type #(hkdf-expand (byte-array 33) nil 32)))))
    (testing "C refuses, so does the binding, and the memory for the result is freed"
      (let [alive (atom 0) malloc @#'bindgen/-malloc free @#'bindgen/-free]
        (with-redefs [bindgen/-malloc (fn [n] (swap! alive inc) (malloc n))
                      bindgen/-free   (fn [p] (swap! alive dec) (free p))]
          (is (= ["refused"] (native [["x25519" k (byte-array 32)]])))
          (is (= :hfn.sodium/low-order-point (error-type #(x25519 k (byte-array 32)))))
          (is (zero? @alive)))))
    (testing "the longest HKDF output is the longest that C gives"
      (is (= [true false] (map #(not= "refused" %) (native [["hkdf-expand" k "-" 8160] ["hkdf-expand" k "-" 8161]]))))
      (is (= :hfn.sodium/bad-length (error-type #(hkdf-expand k nil 8161)))))))

(deftest the-length-that-c-reports-counts
  ;; With more room than C needs, only what C says it wrote is returned.
  (let [roomy (bindgen/operation (bindgen/binding-from @#'na/lib api (assoc-in rules [:operations 'aead-encrypt :params 'c :plus] 100))
                                 'aead-encrypt)
        k (na/random-bytes 32) n (na/random-bytes 12)]
    (is (= (hex (aead-encrypt k n (utf8 "m") nil)) (hex (roomy k n (utf8 "m") nil))))))

(deftest secrets-and-results-are-inputs
  (let [sk (na/random-bytes 32) pk (na/x25519-public-key (na/random-bytes 32))
        s  (na/secret-import! (aclone ^bytes sk))
        q1 (x25519 sk pk) q2 (x25519 s pk)]
    (is (= (hex (hkdf-expand q1 (utf8 "x") 32)) (hex (hkdf-expand q2 (utf8 "x") 32)))
        "a nacljc secret as key; a result in guarded memory as the next key")
    (destroy! q1)
    (is (= :hfn.sodium/destroyed (error-type #(hkdf-expand q1 nil 32))))
    (destroy! q2)
    (na/secret-destroy! s)))

(deftest rules-that-dont-fit-are-refused
  (let [resolved (assoc rules :constants (:constants b))
        bad?     (fn [path f & args] (seq (bindgen/problems api (apply update-in resolved (into [:operations] path) f args))))]
    (is (nil? (bindgen/problems api resolved)))
    (doseq [[what & change]
            [["no size for a fixed-size input"   '[aead-encrypt :params k] dissoc :bytes]
             ["a size that the header gives"     '[xwing-encapsulate :params pk] assoc :bytes 1216]
             ["an output size the header gives"  '[xwing-encapsulate :params ct] assoc :out 1120]
             [":header where it gives none"      '[sha-256 :params out] assoc :out :header]
             ["new memory of another size"       '[xwing-keypair :params pk] (constantly {:new :xwing-secret})]
             ["new memory of unknown size"       '[x25519 :params q] dissoc :bytes]
             ["NULL where the header forbids it" '[aead-encrypt :params npub] (constantly {:null "why not"})]
             ["NULL without a reason"            '[aead-encrypt :params nsec] assoc :null true]
             ["a length that could go negative"  '[aead-decrypt :params c] dissoc :min :too-short]
             ["the wrong length pointer"         '[aead-decrypt :params mlen_p] assoc :length-out 'c]
             ["swapped lengths, mlen style"      '[aead-encrypt :params] merge '{mlen {:length-of ad} adlen {:length-of m}}]
             ["an answer that leaks memory"      '[x25519 :rc] (constantly {:ok 0 :otherwise false})]
             ["a returned map without a secret"  '[xwing-keypair :returns] dissoc :sk]
             [":rc without a failure"            '[sha-256 :rc] dissoc :error]]]
      (is (apply bad? change) what))
    (is (seq (bindgen/problems api (assoc-in rules [:constants :sha256 :c] 'crypto_hash_sha256)))
        "a constant from a function that isn't one")))
