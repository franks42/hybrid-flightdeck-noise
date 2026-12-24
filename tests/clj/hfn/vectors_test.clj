(ns hfn.vectors-test
  "The run of tests/vectors.c, compared byte for byte with vectors/vectors.json."
  (:require [cheshire.core :as json]
            [clojure.test :refer [deftest is]]
            [hfn.core :as hfn]
            [hfn.flightdeck :as fd]
            [hfn.test-util :refer [hex text unhex utf8]]
            [nacljc.core :as na]))

(def v (json/parse-string (slurp "vectors/vectors.json") true))

(defn- test-randomness
  "n bytes derived from the vectors' test seed and a label: see DESIGN.md."
  [label n]
  (let [deck (fd/deck (unhex (:test_seed v)))]
    (try (fd/duplex! deck (utf8 label) 15 n)
         (finally (fd/destroy! deck)))))

(defn- with-test-randomness
  "Call f with hfn.core's two sources of randomness replaced. The labels are
   used up in the order of the handshake."
  [f]
  (let [labels (atom ["initiator skem" "responder ekem" "responder skem"])]
    (with-redefs [hfn/ephemeral-key #(na/secret-import! (test-randomness "initiator e" 32))
                  hfn/encapsulate   (fn [pk]
                                      (let [[[label]] (swap-vals! labels #(subvec % 1))]
                                        (#'na/xwing-encapsulate-deterministic pk (test-randomness label 64))))]
      (f))
    (is (= [] @labels))))

(defn- run-vectors
  "wrap-sk turns a static seed into the key given to the handshake."
  [wrap-sk]
  (let [a-seed (unhex (:initiator_static_seed v))
        b-seed (unhex (:responder_static_seed v))
        a-pk   (na/xwing-public-key a-seed)
        b-pk   (na/xwing-public-key b-seed)
        a      (hfn/init :initiator {:pk a-pk :sk (wrap-sk a-seed) :peer-pk b-pk})
        b      (hfn/init :responder {:pk b-pk :sk (wrap-sk b-seed) :peer-pk a-pk})
        m1     (hfn/write-message1! a (utf8 (:payload1 v)))
        p1     (hfn/read-message1! b m1)
        m2     (hfn/write-message2! b (utf8 (:payload2 v)))
        p2     (hfn/read-message2! a m2)
        h-a    (hfn/handshake-hash a)
        h-b    (hfn/handshake-hash b)
        sa     (hfn/split! a)
        sb     (hfn/split! b)
        t1     (hfn/session-encrypt! sa (utf8 (:transport_i2r_plaintext v)))
        t2     (hfn/session-encrypt! sb (utf8 (:transport_r2i_plaintext v)))]
    (is (= (:message1 v) (hex m1)) "message 1")
    (is (= (:message2 v) (hex m2)) "message 2")
    (is (= (:handshake_hash v) (hex h-a) (hex h-b)) "handshake hash")
    (is (= (:transport_i2r v) (hex t1)) "transport, initiator to responder")
    (is (= (:transport_r2i v) (hex t2)) "transport, responder to initiator")
    (is (= [(:payload1 v) (:payload2 v)] [(text p1) (text p2)]))
    (is (= (:transport_i2r_plaintext v) (text (hfn/session-decrypt! sb t1))))
    (is (= (:transport_r2i_plaintext v) (text (hfn/session-decrypt! sa t2))))
    (run! hfn/session-wipe! [sa sb])))

(deftest reproduces-the-c-vectors
  (is (= (:protocol v) hfn/protocol-name))
  (with-test-randomness #(run-vectors identity)))

(deftest reproduces-the-c-vectors-with-secret-static-keys
  (with-test-randomness (fn [] (run-vectors #(na/secret-import! (aclone ^bytes %))))))

(deftest a-seed-cannot-replace-the-randomness
  (let [keys     (hfn/keypair)
        message1 (fn []
                   (let [hs (hfn/init :initiator (assoc keys :peer-pk (:pk keys) :test-seed (unhex (:test_seed v))))]
                     (try (hex (hfn/write-message1! hs (utf8 "hi"))) (finally (hfn/wipe! hs)))))]
    (is (not= (message1) (message1)))
    (na/secret-destroy! (:sk keys))))
