(ns hfn.scenarios-test
  "The experiments of demo/demo.c, with real randomness."
  (:require [clojure.test :refer [deftest is testing]]
            [hfn.bindgen :as bindgen]
            [hfn.core :as hfn]
            [hfn.flightdeck :as fd]
            [hfn.test-util :refer [error-type flip hex text utf8]]
            [nacljc.core :as na]))

(def alice (hfn/keypair))
(def bob (hfn/keypair))
(def mallory (hfn/keypair))

(defn- initiator [me peer] (hfn/init :initiator (assoc me :peer-pk (:pk peer))))
(defn- responder [me peer] (hfn/init :responder (assoc me :peer-pk (:pk peer))))

(def p1 (utf8 "hello from Alice (0-RTT: encrypted, NOT yet authenticated)"))
(def p2 (utf8 "hello from Bob"))
(def auth-failed ::fd/auth-failed)

(deftest normal-handshake
  (let [a   (initiator alice bob)
        b   (responder bob alice)
        m1  (hfn/write-message1! a p1)
        g1  (hfn/read-message1! b m1)
        m2  (hfn/write-message2! b p2)
        g2  (hfn/read-message2! a m2)
        ha  (hfn/handshake-hash a)
        hb  (hfn/handshake-hash b)
        sa  (hfn/split! a)
        sb  (hfn/split! b)]
    (is (= [(+ 2368 (count p1)) (+ 2304 (count p2))] [(count m1) (count m2)]))
    (is (= [(hex p1) (hex p2)] [(hex g1) (hex g2)]) "both payloads arrive")
    (is (= (hex ha) (hex hb) (hex (:h sa)) (hex (:h sb))) "same handshake hash")
    (is (= ::hfn/out-of-order (error-type #(hfn/split! a))) "no second split")
    (let [c1 (hfn/session-encrypt! sa (utf8 "first"))
          c2 (hfn/session-encrypt! sa (utf8 "second"))
          c3 (hfn/session-encrypt! sa (byte-array 0))]
      (is (= auth-failed (error-type #(hfn/session-decrypt! sb c2))) "out of order")
      (is (= auth-failed (error-type #(hfn/session-decrypt! sb (flip c1 0)))) "tampered")
      (is (= "first" (text (hfn/session-decrypt! sb c1))) "a failure leaves the session usable")
      (is (= auth-failed (error-type #(hfn/session-decrypt! sb c1))) "replayed")
      (is (= "second" (text (hfn/session-decrypt! sb c2))))
      (is (= "" (text (hfn/session-decrypt! sb c3))) "empty message"))
    (is (= "reply" (text (hfn/session-decrypt! sa (hfn/session-encrypt! sb (utf8 "reply"))))))
    (run! hfn/session-wipe! [sa sb])
    (is (= ::fd/destroyed (error-type #(hfn/session-encrypt! sa p1))) "a wiped session is unusable")))

(deftest tampering
  (doseq [[region off] {"ephemeral key e" 10
                        "skem ciphertext" (+ 1216 10)
                        "payload"         (+ 1216 1120 2)}]
    (let [a (initiator alice bob)
          b (responder bob alice)
          m (hfn/write-message1! a p1)]
      (is (= auth-failed (error-type #(hfn/read-message1! b (flip m off)))) (str "message 1, " region))
      (is (= ::hfn/out-of-order (error-type #(hfn/read-message1! b m))) "a failure ends the handshake")
      (hfn/wipe! a)))
  (doseq [[region off] {"ekem ciphertext"           10
                        "encrypted skem ciphertext" (+ 1120 10)
                        "payload"                   (+ 1120 1120 32 2)}]
    (let [a (initiator alice bob)
          b (responder bob alice)]
      (hfn/read-message1! b (hfn/write-message1! a p1))
      (let [m (hfn/write-message2! b p2)]
        (is (= auth-failed (error-type #(hfn/read-message2! a (flip m off)))) (str "message 2, " region)))
      (hfn/wipe! b))))

(deftest message1-can-be-replayed
  (let [a  (initiator alice bob)
        m  (hfn/write-message1! a p1)
        bs [(responder bob alice) (responder bob alice)]]
    (is (= [(hex p1) (hex p1)] (mapv #(hex (hfn/read-message1! % m)) bs)) "accepted twice")
    (run! hfn/wipe! (cons a bs))))

(deftest message1-can-be-forged-but-the-handshake-not-finished
  (let [m (hfn/init :initiator {:pk (:pk alice) :sk (byte-array 32) :peer-pk (:pk bob)})
        b (responder bob alice)
        forged "Alice says: transfer 1000 to Mallory"]
    (is (= forged (text (hfn/read-message1! b (hfn/write-message1! m (utf8 forged)))))
        "Bob accepts it")
    (let [m2 (hfn/write-message2! b p2)]
      (is (= auth-failed (error-type #(hfn/read-message2! m m2))) "Mallory can't read message 2")
      (is (= ::hfn/out-of-order (error-type #(hfn/split! m))) "nor get transport keys"))
    (hfn/wipe! b)))

(deftest wrong-peer-key
  (testing "Bob expects Mallory, but Alice connects"
    (is (= auth-failed (error-type #(hfn/read-message1! (responder bob mallory)
                                                        (hfn/write-message1! (initiator alice bob) p1))))))
  (testing "Alice encapsulated to the wrong responder"
    (is (= auth-failed (error-type #(hfn/read-message1! (responder bob alice)
                                                        (hfn/write-message1! (initiator alice mallory) p1)))))))

(deftest misuse-is-refused
  (is (= ::hfn/out-of-order (error-type #(hfn/read-message1! (initiator alice bob) (byte-array 3000)))))
  (is (= ::hfn/out-of-order (error-type #(hfn/write-message2! (responder bob alice) p2))))
  (is (= ::hfn/out-of-order (error-type #(hfn/split! (initiator alice bob)))))
  (is (= ::hfn/too-short (error-type #(hfn/read-message1! (responder bob alice) (byte-array 2367)))))
  (is (= ::hfn/bad-input (error-type #(hfn/write-message1! (initiator alice bob) "text"))))
  (is (= ::hfn/bad-input (error-type #(hfn/init :initiator (assoc alice :peer-pk (byte-array 1215)))))))

(deftest a-failed-handshake-destroys-its-ephemeral-key
  (let [a (initiator alice bob)
        _ (hfn/write-message1! a p1)
        e (:e-sk @a)]
    ;; An all-zero ekem holds the all-zero X25519 point: the rare ciphertext
    ;; that X-Wing itself refuses, rather than leaving it to the next tag.
    (is (= ::na/call-failed (error-type #(hfn/read-message2! a (byte-array 2400)))))
    (is (na/secret-destroyed? e))
    (is (not (na/secret-destroyed? (:sk alice))) "the static key is the caller's")))

;; ---- two calls at once ----

(defn- during-step
  "Call (step) and, in another thread while its KEM runs, (f)."
  [step f]
  (let [encapsulate @#'hfn/encapsulate]
    (with-redefs [hfn/encapsulate (fn [pk] @(future (f)) (encapsulate pk))]
      (step))))

(deftest a-second-call-does-not-disturb-the-first
  (let [a (initiator alice bob), b (responder bob alice), seen (atom nil)
        m1 (during-step #(hfn/write-message1! a p1)
                        #(reset! seen (mapv error-type [(fn [] (hfn/write-message1! a p1)) (fn [] (hfn/read-message2! a p1))
                                                        (fn [] (hfn/split! a)) (fn [] (hfn/handshake-hash a))])))]
    (is (= (repeat 4 ::hfn/in-use) @seen))
    (is (= (hex p1) (hex (hfn/read-message1! b m1))))
    (is (= (hex p2) (hex (hfn/read-message2! a (hfn/write-message2! b p2)))) "the handshake goes on")
    (run! hfn/session-wipe! [(hfn/split! a) (hfn/split! b)])))

(deftest wiping-during-a-step
  (let [counts (atom {}), e-sk (atom nil)
        count! (fn [k f] (fn [& args] (swap! counts update k (fnil inc 0)) (apply f args)))
        new-key @#'hfn/ephemeral-key]
    (with-redefs [bindgen/-malloc     (count! :malloc @#'bindgen/-malloc)
                  bindgen/-free       (count! :free @#'bindgen/-free)
                  bindgen/-calloc     (count! :calloc @#'bindgen/-calloc)
                  bindgen/-plain-free (count! :plain-free @#'bindgen/-plain-free)
                  hfn/ephemeral-key   #(reset! e-sk (new-key))]
      (let [a (initiator alice bob)]
        (is (= ::hfn/out-of-order (error-type (fn [] (during-step #(hfn/write-message1! a p1) #(hfn/wipe! a))))))
        (is (= ::hfn/out-of-order (error-type #(hfn/handshake-hash a))) "it stays wiped")
        (is (not= :no-throw (error-type #(na/xwing-public-key @e-sk))) "the ephemeral key is gone")))
    (is (pos? (:malloc @counts)))
    (is (= ((juxt :malloc :calloc) @counts) ((juxt :free :plain-free) @counts)) "nothing leaks")))

(deftest many-threads-one-step
  (dotimes [_ 20]
    (let [a       (initiator alice bob), b (responder bob alice)
          go      (promise)
          results (doall (repeatedly 4 #(future @go (try (hfn/write-message1! a p1)
                                                         (catch clojure.lang.ExceptionInfo e (:type (ex-data e)))))))
          _       (deliver go true)
          sent    (filter bytes? (map deref results))]
      (is (= 1 (count sent)) "one message at most")
      (is (= (hex p1) (hex (hfn/read-message1! b (first sent)))))
      (run! hfn/wipe! [a b]))))
