(ns hfn.interop-test
  "Live handshakes between the C implementation (libhfn, from src/hfn.c) and
   the Clojure port, with random keys and payloads, in both roles."
  (:require [babashka.ffi :as ffi]
            [clojure.test :refer [deftest is]]
            [hfn.core :as hfn]
            [hfn.flightdeck :as fd]
            [hfn.test-util :refer [error-type flip hex]]
            [nacljc.core :as na]))

(def ^:private lib
  (ffi/load-library
   (.getAbsolutePath (java.io.File. (if (re-find #"(?i)mac" (System/getProperty "os.name"))
                                      "build/libhfn.dylib" "build/libhfn.so")))))

(ffi/defcfn ^:private -handshake-size {:library lib} "hfn_handshake_size" [] :size_t)
(ffi/defcfn ^:private -session-size {:library lib} "hfn_session_size" [] :size_t)
(ffi/defcfn ^:private -init {:library lib} "hfn_init" [:pointer :int :pointer :pointer :pointer] :void)
(ffi/defcfn ^:private -hash {:library lib} "hfn_handshake_hash" [:pointer :pointer] :void)
(ffi/defcfn ^:private -split {:library lib} "hfn_split" [:pointer :pointer] :int)
(ffi/defcfn ^:private -encrypt {:library lib} "hfn_session_encrypt" [:pointer :pointer :pointer :size_t] :int)
(ffi/defcfn ^:private -decrypt {:library lib} "hfn_session_decrypt" [:pointer :pointer :pointer :size_t] :int)

(def ^:private messages
  (into {} (for [f ["hfn_write_message1" "hfn_read_message1" "hfn_write_message2" "hfn_read_message2"]]
             [f (ffi/cfn lib f [:pointer :pointer :size_t :pointer :pointer :size_t] :int)])))

(defn- in [arena bs]
  (let [p (ffi/alloc arena (max 1 (count bs)))]
    (when (pos? (count bs)) (ffi/write-array p :char bs))
    p))

(defn- out [p n] (if (zero? n) (byte-array 0) (ffi/read-array p :char n)))

(defn- c-message
  "Run one of C's four message functions; returns what it wrote."
  [arena f handshake bs]
  (let [size (+ 4096 (count bs))
        o    (ffi/alloc arena size)
        len  (ffi/alloc arena 8)]
    (is (zero? ((messages f) handshake o size len (in arena bs) (count bs))) f)
    (out o (first (ffi/read-array len :long 1)))))

(defn- random-payload []
  (na/random-bytes (rand-nth [0 1 31 32 33 160 1000 (rand-int 9000)])))

(defn- run-handshake
  "One handshake with the Clojure side in the given role."
  [arena role]
  (let [clj-keys (hfn/keypair)
        c-sk     (na/random-bytes 32)
        c-pk     (na/xwing-public-key c-sk)
        [p1 p2]  (repeatedly random-payload)
        hs       (hfn/init role (assoc clj-keys :peer-pk c-pk))
        c-hs     (ffi/alloc arena (-handshake-size))
        c-ses    (ffi/alloc arena (-session-size))
        c-run    (partial c-message arena)]
    (-init c-hs (if (= role :initiator) 2 1) (in arena c-pk) (in arena c-sk) (in arena (:pk clj-keys)))
    (is (= [(hex p1) (hex p2)]
           (if (= role :initiator)
             [(hex (c-run "hfn_read_message1" c-hs (hfn/write-message1! hs p1)))
              (hex (hfn/read-message2! hs (c-run "hfn_write_message2" c-hs p2)))]
             [(hex (hfn/read-message1! hs (c-run "hfn_write_message1" c-hs p1)))
              (hex (c-run "hfn_read_message2" c-hs (hfn/write-message2! hs p2)))]))
        "both payloads arrive")
    (let [h (ffi/alloc arena 32)]
      (-hash c-hs h)
      (is (= (hex (out h 32)) (hex (hfn/handshake-hash hs)))))
    (is (zero? (-split c-hs c-ses)))
    (let [session (hfn/split! hs)]
      (dotimes [_ 4]
        (let [m (random-payload)
              n (count m)
              c (hfn/session-encrypt! session m)
              o (ffi/alloc arena (+ n 32))]
          (is (= -1 (-decrypt c-ses o (in arena (flip c (rand-int (count c)))) (count c)))
              "C refuses a tampered message from Clojure")
          (is (zero? (-decrypt c-ses o (in arena c) (count c))))
          (is (= (hex m) (hex (out o n))) "Clojure to C"))
        (let [m (random-payload)
              n (count m)
              o (ffi/alloc arena (+ n 32))
              _ (-encrypt c-ses o (in arena m) n)
              c (out o (+ n 32))]
          (is (= ::fd/auth-failed (error-type #(hfn/session-decrypt! session (flip c (rand-int (count c))))))
              "Clojure refuses a tampered message from C")
          (is (= (hex m) (hex (hfn/session-decrypt! session c))) "C to Clojure")))
      (hfn/session-wipe! session))
    (na/secret-destroy! (:sk clj-keys))))

(deftest clojure-and-c-complete-handshakes
  (doseq [role [:initiator :responder], _ (range 25)]
    (with-open [arena (ffi/confined-arena)]
      (run-handshake arena role))))
