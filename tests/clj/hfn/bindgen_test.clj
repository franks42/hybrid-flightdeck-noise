(ns hfn.bindgen-test
  "The checks that stop rules that don't fit the header from loading. What the
   binding does is compared with C in hfn.native-test."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [hfn.bindgen :as bindgen]
            [hfn.flightdeck :as fd]
            [hfn.test-util :refer [error-type hex]]
            [nacljc.core :as na]))

;; ---- rules that don't fit are refused ----

(defn- resource [path] (edn/read-string (slurp (io/resource path))))
(def ^:private api (resource "hfn/flightdeck.api.edn"))
(def ^:private raw-rules (resource "hfn/flightdeck.rules.edn"))
(def ^:private rules
  "With the constants that the library gives filled in."
  (assoc raw-rules :constants (:constants @#'fd/b)))

(defn- rule-problems [path f & args]
  (bindgen/problems api (apply update-in rules (into [:operations] path) f args)))

(deftest the-rules-fit (is (nil? (bindgen/problems api rules))))

(deftest rules-that-dont-fit-are-refused
  (doseq [[what path f & args]
          [["a parameter without a rule"      '[encrypt! :params] dissoc 'ad_len]
           ["a rule for no parameter"         '[encrypt! :params] assoc 'nope {:value 0}]
           ["a misspelt option"               '[deck :params key] assoc :maxx 160]
           ["swapped lengths"                 '[encrypt! :params] merge '{m_len {:length-of ad} ad_len {:length-of m}}]
           ["output longer than C is told"    '[duplex! :params out] assoc :out 64]
           ["output size from nowhere"        '[encrypt! :params c] assoc :out 'nope]
           ["writing to a const pointer"      '[duplex! :params in] (constantly {:out 32})]
           ["reading a writable pointer"      '[encrypt! :params c] (constantly '{:in plaintext})]
           ["the wrong structure"             '[encrypt! :params bo] assoc :use :deck]
           ["NULL with a non-zero length"     '[absorb! :params out_len] assoc :value 32]
           ["new memory of a size C isn't told" '[duplex-key! :params out_len] (constantly {:value 65})]
           ["an unbounded integer"            '[duplex! :params trailer] dissoc :range]
           ["a negative length"               '[duplex! :params out_len] assoc :range [-1 10]]
           ["an unknown enum constant"        '[deck :params variant] assoc :enum 'NOPE]
           ["an ignored return code"          '[decrypt!] dissoc :rc]
           ["a return code of a void function" '[encrypt!] assoc :rc {:ok 0 :error :auth-failed}]
           ["returning an input"              '[encrypt! :returns] (constantly 'm)]
           ["leaked new memory"               '[deck :returns] (constantly nil)]
           ["an argument that isn't used"     '[deck :args] conj 'x]
           ["a part without a minimum"        '[decrypt! :params c] dissoc :too-short]
           ["an unknown function"             '[deck :c] (constantly 'flightdeck_nope)]
           ["public memory that takes secrets" '[transcript-absorb! :params in] dissoc :only-bytes]
           ["public memory with a secret key"  '[deck :params deck] assoc :new :transcript]
           ["a guarded copy of public memory"  '[transcript-clone :copy] (constantly :key)]]]
    (is (seq (apply rule-problems path f args)) what))
  (is (seq (bindgen/problems api (assoc-in rules [:memory :key :public] true))) "a key can't be public"))

(deftest the-stack-is-wiped
  (testing "the rules must say how much"
    (is (seq (bindgen/problems api (dissoc rules :stack-bytes))))
    (is (seq (bindgen/problems api (assoc rules :stack-bytes 0)))))
  (let [wiped (atom []), wipe @#'bindgen/-stackzero
        after (fn [f] (reset! wiped []) (f) @wiped)]
    (with-redefs [bindgen/-stackzero (fn [n] (swap! wiped conj n) (wipe n))]
      (let [d (fd/deck nil), t (fd/transcript), b (fd/bo nil), in (byte-array 40)]
        (is (= [32768] (after #(fd/absorb! d in 1))) "after a call")
        (is (= [32768] (after #(error-type (fn [] (fd/decrypt! b in nil))))) "and one that C refuses")
        (is (= [] (after #(error-type (fn [] (fd/absorb! d in 0))))) "not when C wasn't called")
        (is (= [] (after #(fd/transcript-absorb! t in 1))) "nor for public data")
        (run! fd/destroy! [d t b])))))

(deftest constants-from-the-library
  (let [with-key-max #(assoc-in raw-rules [:constants :key-max] %)
        key-max      (fn [variant]
                       (get-in (bindgen/binding-from @#'fd/lib api (with-key-max {:c 'flightdeck_key_len_max :args [variant]}))
                               [:constants :key-max]))]
    (is (= [160 128] (map key-max '[FLIGHTDECK_TURBOSHAKE128 FLIGHTDECK_TURBOSHAKE256])))
    (doseq [[what c] '[["a missing argument"       {:c flightdeck_key_len_max}]
                       ["an unknown enum constant" {:c flightdeck_key_len_max :args [NOPE]}]
                       ["one argument too many"    {:c flightdeck_key_len_max :args [FLIGHTDECK_SHAKE128 FLIGHTDECK_SHAKE128]}]
                       ["not a number"             {:c flightdeck_init :args []}]
                       ["an unknown function"      {:c nope}]]]
      (is (= ::bindgen/bad-rules (error-type #(bindgen/binding-from @#'fd/lib api (with-key-max c)))) what))))

(deftest a-changed-header-is-noticed
  (doseq [[what path f & args]
          [["a new parameter"   '[flightdeck_duplex :params] conj '[flags :unsigned-int]]
           ["a renamed one"     '[flightdeck_duplex :params 0] assoc 0 'cipher]
           ["another type"      '[flightdeck_duplex :params 2] assoc 1 :uint32_t]
           ["a new return code" '[flightdeck_bo_encrypt :returns] (constantly :int)]
           ["a removed function" '[] dissoc 'flightdeck_init]]]
    (is (seq (bindgen/problems (apply update-in api (into [:functions] path) f args) rules)) what))
  (testing "and stops the binding from loading"
    (is (= ::bindgen/bad-rules
           (error-type #(bindgen/binding-from nil (update api :functions dissoc 'flightdeck_init) rules))))))

(deftest only-64-bit-lengths
  (is (= [] (#'bindgen/platform-problems (constantly 8))))
  (is (= 2 (count (#'bindgen/platform-problems (constantly 4))))))

;; ---- memory that is used and destroyed at the same time ----

(defn- during
  "Operation op-name, with (f) called while its C function runs."
  [op-name f]
  (let [b @#'fd/b
        c (get-in b [:operations op-name :c])]
    (bindgen/operation (update-in b [:c-functions c] (fn [g] (fn [& args] (f) (apply g args)))) op-name)))

(defn- counting-frees
  "Call (f frees), where @frees counts what goes back to sodium_free."
  [f]
  (let [frees (atom 0), free @#'bindgen/-free]
    (with-redefs [bindgen/-free (fn [p] (swap! frees inc) (free p))]
      (f frees))))

(deftest destroying-during-a-call
  (counting-frees
   (fn [frees]
     (let [d (fd/deck nil), same (fd/deck nil), in (byte-array 100)
           seen (atom nil)
           duplex! (during 'duplex! #(do (fd/destroy! d)
                                         (fd/destroy! d)
                                         (reset! seen [@frees (error-type (fn [] (fd/absorb! d in 1)))])))]
       (is (= (hex (fd/duplex! same in 3 32)) (hex (duplex! d in 3 32))) "the call completes")
       (is (= [0 ::fd/destroyed] @seen) "not freed under C, but closed to new calls")
       (is (= 1 @frees) "then freed, once")
       (fd/destroy! d)
       (is (= 1 @frees))
       (fd/destroy! same))))
  (testing "a key that is only read, through a view"
    (counting-frees
     (fn [frees]
       (let [d (fd/deck nil), key (fd/duplex-key! d (byte-array 1) 3), [half] (fd/key-halves key)
             seen (atom nil)
             bo ((during 'bo #(do (fd/destroy! key) (reset! seen @frees))) half)]
         (is (= [0 1] [@seen @frees]))
         (run! fd/destroy! [d bo]))))))

(deftest using-during-a-call
  (let [d (fd/deck nil), key (fd/duplex-key! d (byte-array 1) 3), [half] (fd/key-halves key)
        in (byte-array 10), seen (atom nil)]
    ((during 'absorb! #(reset! seen (mapv error-type [(fn [] (fd/absorb! d in 1)) (fn [] (fd/clone d))]))) d in 1)
    (is (= [::fd/in-use ::fd/in-use] @seen) "a structure has one user")
    (fd/absorb! d in 1)
    (fd/destroy! ((during 'bo #(fd/destroy! (fd/bo half))) half))
    (is (nil? (fd/destroy! key)) "a key can be read twice at once")
    (testing "a refused call lets go again"
      (is (= ::fd/bad-trailer (error-type #(fd/absorb! d in 99))))
      (is (nil? (fd/absorb! d in 1))))
    (fd/destroy! d)))

(deftest threads
  (counting-frees
   (fn [frees]
     (dotimes [_ 100]
       (let [d       (fd/deck nil)
             in      (na/random-bytes 5000)
             use!    #(loop [n 0] (let [e (error-type (fn [] (fd/absorb! d in 1)))]
                                    (if (and (< n 10000) (contains? #{:no-throw ::fd/in-use} e)) (recur (inc n)) e)))
             workers (doall (repeatedly 3 #(future (use!))))]
         (Thread/sleep 0 (rand-int 500000))
         (fd/destroy! d)
         (is (= [::fd/destroyed] (distinct (map deref workers))))))
     (is (= 100 @frees)))))
