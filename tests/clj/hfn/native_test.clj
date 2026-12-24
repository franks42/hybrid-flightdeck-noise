(ns hfn.native-test
  "The FlightDeck binding against C code that uses flightdeck.h natively
   (tests/flightdeck_driver.c)."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hfn.flightdeck :as fd]
            [hfn.test-util :refer [drivers error-type hex]]
            [nacljc.core :as na]))

(defn- driver [commands]
  (sh/sh (str drivers "/flightdeck_driver") :in (str (str/join "\n" (map #(str/join " " %) commands)) "\n")))

(defn- arg [x] (cond (not (bytes? x)) x, (zero? (count x)) "-", :else (hex x)))

(deftest struct-sizes
  (is (= (str/join " " (map (:sizes @#'fd/b) [:deck :bo])) (str/trim (:out (driver [["sizes"]]))))))

;; ---- the same random calls give the same bytes ----

(defn- with-destroy [x f] (try (f x) (finally (fd/destroy! x))))

(defn- run-binding
  "What each command returns, through the binding, printed as the driver does."
  [[[_ key] _ & commands]]
  (with-destroy (fd/deck key)
    (fn [d]
      (with-destroy (fd/bo key)
        (fn [a]
          (with-destroy (fd/bo key)
            (fn [b]
              (mapv (fn [[op x y n]]
                      (case op
                        "absorb"    (str (fd/absorb! d x y))
                        "duplex"    (hex (fd/duplex! d x y n))
                        "clone"     (with-destroy (fd/clone d) #(hex (fd/duplex! % x y n)))
                        "key"       (with-destroy (fd/duplex-key! d x y)
                                      (fn [k] (str/join (for [half (fd/key-halves k)]
                                                          (with-destroy (fd/deck half) #(hex (fd/duplex! % half 1 32)))))))
                        "bo-absorb" (str (fd/bo-absorb! a x) (fd/bo-absorb! b x))
                        "message"   (let [c (fd/encrypt! a x y)]
                                      (is (= (hex x) (hex (fd/decrypt! b c y))))
                                      (hex c))))
                    commands))))))))

(defn- random-commands []
  (let [bs      #(na/random-bytes (rand-nth [0 1 31 32 33 159 160 161 1000 (rand-int 9000)]))
        trailer #(inc (rand-int 31))
        key     (na/random-bytes (rand-nth [0 1 32 160 (rand-int 161)]))]
    (into [["deck" key] ["bo" key fd/tag-bytes]]
          (repeatedly 12 #(case (int (rand-int 6))
                            0 ["absorb" (bs) (trailer)]
                            1 ["duplex" (bs) (trailer) (inc (rand-int 5000))]
                            2 ["clone" (bs) (trailer) (inc (rand-int 5000))]
                            3 ["key" (bs) (trailer)]
                            4 ["bo-absorb" (bs)]
                            5 ["message" (bs) (bs)])))))

(deftest random-calls-agree-with-c
  (let [runs (vec (repeatedly 40 random-commands))
        {:keys [exit out err]} (driver (map #(map arg %) (apply concat runs)))]
    (is (= [0 ""] [exit err]))
    (is (= (mapcat run-binding runs)
           (mapcat #(drop 2 %) (partition 14 (str/split out #"\n" -1)))))))

;; ---- the limits in the rules are the ones at which C aborts ----

(def ^:private rules
  (edn/read-string (slurp (io/resource "hfn/flightdeck.rules.edn"))))

(defn- rule [op param] (get-in rules [:operations op :params param]))
(defn- c-accepts?
  "Does C run the command, rather than abort()? A sanitizer's report can end
   the driver with the same exit code, but unlike abort() it prints something."
  [& command]
  (let [{:keys [exit err]} (driver [["deck" "-"] (map arg command)])]
    (when-not (and (contains? #{0 134} exit) (= "" err))
      (throw (ex-info (str "driver failed: " err) {:exit exit})))
    (zero? exit)))

(deftest limits-are-where-c-aborts
  (testing "trailers"
    (doseq [op '[absorb! duplex! duplex-key!]
            :let [[lo hi] (:range (rule op 'trailer))]]
      (is (= [false true true false]
             (map #(c-accepts? "absorb" (byte-array 1) %) [(dec lo) lo hi (inc hi)])) op)))
  (testing "key lengths"
    (doseq [[op command] {'deck #(vector "deck" %), 'bo #(vector "bo" % 32)}
            :let [most (:max (rule op 'key))]]
      (is (= [true false] (map #(apply c-accepts? (command (byte-array %))) [most (inc most)])) op)))
  (testing "the binding draws the same lines"
    (with-destroy (fd/deck nil)
      (fn [d] (is (= [::fd/bad-trailer :no-throw :no-throw ::fd/bad-trailer]
                     (map (fn [t] (error-type #(fd/absorb! d nil t))) [0 1 31 32])))))
    (is (= [:no-throw ::fd/bad-length]
           (map (fn [n] (error-type #(fd/destroy! (fd/deck (byte-array n))))) [160 161])))))
