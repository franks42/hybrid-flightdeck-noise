(ns hfn.flightdeck-test
  "The guards between Clojure and C. Without them, most of these calls would
   abort() the process or touch the wrong memory."
  (:require [clojure.test :refer [deftest is testing]]
            [hfn.flightdeck :as fd]
            [hfn.test-util :refer [error-type flip hex text utf8]]
            [nacljc.core :as na]))

(deftest the-library-loads
  (is (contains? #{"avx512" "avx2" "simd128" "neon-sha3" "neon" "portable"} (fd/implementation))))

(deftest clones-go-their-own-way
  (let [d (fd/deck nil)
        _ (fd/absorb! d (utf8 "x") 3)
        c (fd/clone d)
        out #(hex (fd/duplex! % (utf8 "y") 5 32))]
    (is (= (out d) (out c)) "same state, same output")
    (fd/absorb! c nil 3)
    (is (not= (out d) (out c)))
    (fd/destroy! d)
    (is (= 64 (count (out c))) "a clone outlives the original")
    (fd/destroy! c)))

(deftest keys-of-every-kind-are-the-same-key
  (let [bs  (byte-array (range 32))
        s   (na/secret-import! (aclone bs))
        out (fn [k] (let [d (fd/deck k)]
                      (try (hex (fd/duplex! d k 9 32)) (finally (fd/destroy! d)))))]
    (is (= (out bs) (out s)) "a byte array and a secret")
    (na/secret-destroy! s)
    (testing "duplex-key! squeezes what duplex! would"
      (let [d1 (fd/deck bs)
            d2 (fd/deck bs)
            k  (fd/duplex-key! d1 nil 13)
            b  (fd/duplex! d2 nil 13 64)
            halves (fd/key-halves k)]
        (is (= (mapv out halves) (mapv #(out (byte-array %)) (partition 32 b))))
        (run! fd/destroy! [d1 d2 k])
        (is (= ::fd/destroyed (error-type #(out (first halves)))) "halves die with their key")))))

(deftest bad-calls-throw-instead-of-aborting
  (let [d (fd/deck nil) b (fd/bo (byte-array 32))]
    (is (nil? (fd/destroy! (fd/deck (byte-array 160)))) "the longest key")
    (is (= ::fd/bad-length (error-type #(fd/deck (byte-array 161)))))
    (is (= ::fd/bad-length (error-type #(fd/bo (byte-array 161)))))
    (doseq [t [0 32 -1 nil 3.0]]
      (is (= ::fd/bad-trailer (error-type #(fd/absorb! d nil t))) (pr-str t))
      (is (= ::fd/bad-trailer (error-type #(fd/duplex! d nil t 32))) (pr-str t))
      (is (= ::fd/bad-trailer (error-type #(fd/duplex-key! d nil t))) (pr-str t)))
    (doseq [n [0 -1 nil]]
      (is (= ::fd/bad-length (error-type #(fd/duplex! d nil 3 n))) (pr-str n)))
    (doseq [x ["text" [1 2] (int-array 4) d]]
      (is (= ::fd/bad-input (error-type #(fd/absorb! d x 3))))
      (is (= ::fd/bad-input (error-type #(fd/deck x))))
      (is (= ::fd/bad-input (error-type #(fd/encrypt! b x nil))))
      (is (= ::fd/bad-input (error-type #(fd/encrypt! b nil x))))
      (is (= ::fd/bad-input (error-type #(fd/decrypt! b x nil)))))
    (testing "a deck is not a session, nor the other way round"
      (is (= ::fd/bad-input (error-type #(fd/absorb! b nil 3))))
      (is (= ::fd/bad-input (error-type #(fd/encrypt! d nil nil)))))
    (fd/destroy! d)
    (is (nil? (fd/destroy! d)) "destroying twice is a no-op")
    (is (= ::fd/destroyed (error-type #(fd/absorb! d nil 3))))
    (is (= ::fd/destroyed (error-type #(fd/clone d))))
    (fd/destroy! b)))

(deftest deck-bo-round-trip
  (let [k (byte-array 32) a (fd/bo k) b (fd/bo k) ad (utf8 "ad")
        c (fd/encrypt! a (utf8 "message") ad)]
    (is (= (+ 7 32) (count c)))
    (is (= ::fd/auth-failed (error-type #(fd/decrypt! b c nil))) "other associated data")
    (is (= ::fd/auth-failed (error-type #(fd/decrypt! b (flip c 38) ad))) "tag")
    (is (= ::fd/auth-failed (error-type #(fd/decrypt! b (byte-array 31) ad))) "shorter than a tag")
    (is (= "message" (text (fd/decrypt! b c ad))) "failures leave the session as it was")
    (run! fd/destroy! [a b])))

(deftest transcripts
  (let [t (fd/transcript), d (fd/deck nil), in (utf8 "public")]
    (fd/transcript-absorb! t in 7)
    (fd/absorb! d in 7)
    (let [c (fd/transcript-clone t)]
      (is (= (hex (fd/duplex! d nil 11 500)) (hex (fd/transcript-squeeze! c 11 500)) (hex (fd/transcript-squeeze! t 11 500)))
          "the same as an unkeyed deck")
      (na/with-secret [s (na/secret-random 32)]
        (is (= ::fd/bad-input (error-type #(fd/transcript-absorb! t s 7))) "no secrets"))
      (is (= ::fd/bad-input (error-type #(fd/absorb! t in 7)) (error-type #(fd/transcript-absorb! d in 7)))
          "the two kinds don't mix")
      (run! fd/destroy! [c t t d])
      (is (= ::fd/destroyed (error-type #(fd/transcript-absorb! t in 7)))))))
