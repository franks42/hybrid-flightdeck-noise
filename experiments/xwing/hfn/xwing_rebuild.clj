(ns hfn.xwing-rebuild
  "X-Wing rebuilt from ML-KEM-768 and X25519, to learn how a hybrid KEM joins
   its parts: see xwing-rebuild.md. An experiment, NOT for use: the protocol
   uses libsodium's own X-Wing, which this must match byte for byte.

   A secret key is a 32-byte seed. Seeds, randomness and shared secrets stay in
   guarded memory (nacljc secrets or native memory); byte arrays work too, for
   test data. Release a shared secret with destroy!."
  (:require [hfn.bindgen :as bindgen]
            [nacljc.core :as na]))

(def ^:private b
  (bindgen/load-binding @#'na/lib "hfn/xwing_rebuild.api.edn" "hfn/xwing_rebuild.rules.edn"))

(def expand            (bindgen/operation b 'expand))
(def expanded-parts    (bindgen/operation b 'expanded-parts))
(def mlkem-keypair     (bindgen/operation b 'mlkem-keypair))
(def mlkem-encapsulate (bindgen/operation b 'mlkem-encapsulate))
(def mlkem-decapsulate (bindgen/operation b 'mlkem-decapsulate))
(def x25519-public     (bindgen/operation b 'x25519-public))
(def x25519            (bindgen/operation b 'x25519))
(def hasher            (bindgen/operation b 'hasher))
(def hasher-add!       (bindgen/operation b 'hasher-add!))
(def hasher-finish!    (bindgen/operation b 'hasher-finish!))
(def sha3-256          (bindgen/operation b 'sha3-256))
(def destroy!          (bindgen/operation b 'destroy!))

(bindgen/document! b 'hfn.xwing-rebuild)

(def ^:private mlkem-pk-bytes (get-in b [:constants :mlkem-pk]))
(def ^:private mlkem-ct-bytes (get-in b [:constants :mlkem-ct]))
(def ^:private x25519-bytes (get-in b [:constants :x25519-bytes]))
(def pk-bytes (+ mlkem-pk-bytes x25519-bytes))
(def ct-bytes (+ mlkem-ct-bytes x25519-bytes))

(def ^:private label (byte-array [0x5c 0x2e 0x2f 0x2f 0x5e 0x5c])) ; \.//^\

(def x-wing
  "What X-Wing's combiner hashes, in this order. The experiments leave some out."
  [:ss-mlkem :ss-x25519 :ct-x25519 :pk-x25519 :label])

(defn- with-native
  "Call (f x) and destroy x afterwards."
  [x f]
  (try (f x) (finally (destroy! x))))

(defn- split-at-byte
  "The first n bytes of bs and the rest. Throws ::bad-length unless bs has total bytes."
  [what ^bytes bs n total]
  (when-not (and (bytes? bs) (= total (alength bs)))
    (throw (ex-info (str "hfn: " what " must be " total " bytes") {:type ::bad-length})))
  [(java.util.Arrays/copyOfRange bs 0 (int n)) (java.util.Arrays/copyOfRange bs (int n) (int total))])

(defn- join [^bytes a ^bytes c]
  (let [out (java.util.Arrays/copyOf a (+ (alength a) (alength c)))]
    (System/arraycopy c 0 out (alength a) (alength c))
    out))

(defn- combine
  "The shared secret: SHA3-256 of the named inputs, in order."
  [inputs values]
  (with-native (hasher)
    (fn [h]
      (doseq [k inputs] (hasher-add! h (get values k)))
      (hasher-finish! h))))

(defn- with-keys
  "Expand a seed and call f with both key pairs: {:mlkem-pk :mlkem-sk :x25519-pk :x25519-sk}."
  [seed f]
  (with-native (expand seed)
    (fn [expanded]
      (let [[mlkem-seed x25519-sk] (expanded-parts expanded)
            {:keys [pk sk]}        (mlkem-keypair mlkem-seed)]
        (with-native sk
          #(f {:mlkem-pk pk :mlkem-sk % :x25519-pk (x25519-public x25519-sk) :x25519-sk x25519-sk}))))))

(defn public-key
  "The 1216-byte X-Wing public key of a 32-byte seed."
  [seed]
  (with-keys seed (fn [{:keys [mlkem-pk x25519-pk]}] (join mlkem-pk x25519-pk))))

(defn encapsulate-with
  "encapsulate with the caller's randomness, two times 32 bytes: for ML-KEM, and
   the fresh X25519 secret key. For tests: using them twice breaks the KEM."
  ([pk randomness] (encapsulate-with pk randomness x-wing))
  ([pk [mlkem-randomness x25519-sk] inputs]
   (let [[mlkem-pk x25519-pk] (split-at-byte "an X-Wing public key" pk mlkem-pk-bytes pk-bytes)
         ct-x25519            (x25519-public x25519-sk)]
     (with-native (x25519 x25519-sk x25519-pk)
       (fn [ss-x25519]
         (let [{:keys [ciphertext shared-secret]} (mlkem-encapsulate mlkem-pk mlkem-randomness)]
           (with-native shared-secret
             (fn [ss-mlkem]
               {:ciphertext    (join ciphertext ct-x25519)
                :shared-secret (combine inputs {:ss-mlkem ss-mlkem :ss-x25519 ss-x25519 :ct-x25519 ct-x25519
                                                :pk-x25519 x25519-pk :label label})}))))))))

(defn encapsulate
  "A fresh shared secret for the holder of pk: {:ciphertext :shared-secret}."
  [pk]
  (na/with-secret [r1 (na/secret-random 32)]
    (na/with-secret [r2 (na/secret-random 32)]
      (encapsulate-with pk [r1 r2]))))

(defn decapsulate
  "The shared secret in ct, for the key pair of seed."
  ([seed ct] (decapsulate seed ct x-wing))
  ([seed ct inputs]
   (let [[ct-mlkem ct-x25519] (split-at-byte "an X-Wing ciphertext" ct mlkem-ct-bytes ct-bytes)]
     (with-keys seed
       (fn [{:keys [mlkem-sk x25519-sk x25519-pk]}]
         (with-native (mlkem-decapsulate mlkem-sk ct-mlkem)
           (fn [ss-mlkem]
             (with-native (x25519 x25519-sk ct-x25519)
               (fn [ss-x25519]
                 (combine inputs {:ss-mlkem ss-mlkem :ss-x25519 ss-x25519 :ct-x25519 ct-x25519
                                  :pk-x25519 x25519-pk :label label}))))))))))
