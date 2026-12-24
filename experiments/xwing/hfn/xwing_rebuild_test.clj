(ns hfn.xwing-rebuild-test
  "The rebuilt X-Wing against libsodium's, and what each input of the combiner
   is for. See xwing-rebuild.md."
  (:require [babashka.ffi :as ffi]
            [clojure.test :refer [deftest is testing]]
            [hfn.bindgen :as bindgen]
            [hfn.test-util :refer [error-type flip hex]]
            [hfn.vectors-test :as vectors]
            [hfn.xwing-rebuild :as x]
            [nacljc.core :as na]))

(defn- fingerprint
  "The SHA3-256 of a shared secret, ours or nacljc's. Destroys it."
  [s]
  (try (hex (x/sha3-256 s))
       (finally (if (na/secret? s) (na/secret-destroy! s) (x/destroy! s)))))

(defn- show [{:keys [ciphertext shared-secret]}] [(hex ciphertext) (fingerprint shared-secret)])

(defn- halves [^bytes r] [(java.util.Arrays/copyOfRange r 0 32) (java.util.Arrays/copyOfRange r 32 64)])

(defn- flip-top-bit
  "Flip the top bit of the last byte. X25519 ignores that bit of a public key."
  [^bytes bs]
  (let [c (aclone bs), i (dec (alength c))]
    (aset-byte c i (unchecked-byte (bit-xor (aget c i) 0x80)))
    c))

(deftest same-bytes-as-libsodium
  (dotimes [_ 25]
    (let [seed (na/random-bytes 32)
          r    (na/random-bytes 64)
          pk   (na/xwing-public-key seed)]
      (is (= (hex pk) (hex (x/public-key seed))))
      (is (= (show (#'na/xwing-encapsulate-deterministic pk r))
             (show (x/encapsulate-with pk (halves r)))))
      (testing "any ciphertext, also one that nobody made for this key"
        (let [ct (na/random-bytes x/ct-bytes)]
          (is (= (fingerprint (na/xwing-decapsulate seed ct)) (fingerprint (x/decapsulate seed ct)))))))))

(deftest each-opens-the-other
  (dotimes [_ 10]
    (na/with-secret [seed (na/secret-random 32)]
      (let [pk     (x/public-key seed)
            ours   (x/encapsulate pk)
            theirs (na/xwing-encapsulate pk)]
        (is (= (fingerprint (:shared-secret ours)) (fingerprint (na/xwing-decapsulate seed (:ciphertext ours)))))
        (is (= (fingerprint (:shared-secret theirs)) (fingerprint (x/decapsulate seed (:ciphertext theirs)))))))))

(deftest both-refuse-a-zero-x25519-part
  (let [seed (na/random-bytes 32)
        ct   (:ciphertext (x/encapsulate-with (x/public-key seed) (halves (na/random-bytes 64))))
        bad  (java.util.Arrays/copyOf ^bytes (java.util.Arrays/copyOf ^bytes ct 1088) 1120)]
    (is (= :nacljc.core/call-failed (error-type #(na/xwing-decapsulate seed bad))))
    (is (= ::x/low-order-point (error-type #(x/decapsulate seed bad))))
    (is (= ::x/bad-length (error-type #(x/decapsulate seed (byte-array 1119)))))
    (is (= ::x/bad-length (error-type #(x/public-key (byte-array 31)))))))

(defn- ->nacljc
  "Our shared secret as a nacljc secret, copied inside guarded memory. Destroys ours."
  [s]
  (try (#'bindgen/lend nil s (fn [p] (#'na/new-secret! 32 #(ffi/copy p % 32))))
       (finally (x/destroy! s))))

(deftest the-handshake-runs-on-it
  (let [calls  (atom {})
        called #(swap! calls update % (fnil inc 0))]
    (with-redefs [na/xwing-public-key  (fn [seed] (called :public-key) (x/public-key seed))
                  na/xwing-encapsulate (fn [_] (throw (ex-info "the vectors replace this" {})))
                  na/xwing-decapsulate (fn [seed ct] (called :decapsulate) (->nacljc (x/decapsulate seed ct)))
                  na/xwing-encapsulate-deterministic
                  (fn [pk r] (called :encapsulate) (update (x/encapsulate-with pk (halves r)) :shared-secret ->nacljc))]
      (vectors/reproduces-the-c-vectors))
    (is (= {:public-key 3 :encapsulate 3 :decapsulate 3} @calls))))

;; ---------------------------------------------------------------------------
;; Experiments: a combiner with one input less
;; ---------------------------------------------------------------------------

(defn- without [k] (vec (remove #{k} x/x-wing)))

(deftest what-the-x25519-ciphertext-is-for
  (let [seed   (na/random-bytes 32)
        pk     (x/public-key seed)
        r      (halves (na/random-bytes 64))
        secret (fn [ct inputs] (fingerprint (x/decapsulate seed ct inputs)))
        ct     (:ciphertext (x/encapsulate-with pk r))
        other  (flip-top-bit ct)]
    (is (not= (hex ct) (hex other)))
    (is (not= (secret ct x/x-wing) (secret other x/x-wing)))
    (is (= (secret ct (without :ct-x25519)) (secret other (without :ct-x25519)))
        "two ciphertexts, one secret")))

(deftest what-the-x25519-public-key-is-for
  (let [pk     (x/public-key (na/random-bytes 32))
        other  (flip-top-bit pk)
        r      (halves (na/random-bytes 64))
        secret (fn [pk inputs] (second (show (x/encapsulate-with pk r inputs))))]
    (is (not= (secret pk x/x-wing) (secret other x/x-wing)))
    (is (= (secret pk (without :pk-x25519)) (secret other (without :pk-x25519)))
        "two public keys, one secret")))

(deftest what-the-label-is-for
  (let [seed (na/random-bytes 32)
        open (fn [inputs]
               (let [{:keys [ciphertext shared-secret]} (x/encapsulate-with (x/public-key seed) (halves (na/random-bytes 64)) inputs)]
                 (= (fingerprint shared-secret) (fingerprint (x/decapsulate seed ciphertext inputs)))))]
    (is (open x/x-wing))
    (is (open (without :label)) "both sides still agree: nothing shows that it is missing")))

(deftest why-the-mlkem-ciphertext-can-be-left-out
  (let [seed   (na/random-bytes 32)
        ct     (:ciphertext (x/encapsulate-with (x/public-key seed) (halves (na/random-bytes 64))))
        secret #(fingerprint (x/decapsulate seed %))]
    (doseq [offset [0 500 1087]]
      (is (not= (secret ct) (secret (flip ct offset))) "ML-KEM itself notices the change"))))
