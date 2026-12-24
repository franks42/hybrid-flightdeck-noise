(ns hfn.bindgen-test
  "The checks that stop rules that don't fit the header from loading. What the
   binding does is compared with C in hfn.native-test."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [hfn.bindgen :as bindgen]
            [hfn.test-util :refer [error-type]]))

;; ---- rules that don't fit are refused ----

(defn- resource [path] (edn/read-string (slurp (io/resource path))))
(def ^:private api (resource "hfn/flightdeck.api.edn"))
(def ^:private rules (resource "hfn/flightdeck.rules.edn"))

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
           ["an unknown function"             '[deck :c] (constantly 'flightdeck_nope)]]]
    (is (seq (apply rule-problems path f args)) what)))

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
