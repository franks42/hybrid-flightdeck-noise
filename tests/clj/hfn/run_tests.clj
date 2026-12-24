(ns hfn.run-tests
  (:require [clojure.test :as t]
            [hfn.bindgen-test]
            [hfn.flightdeck :as fd]
            [hfn.flightdeck-test]
            [hfn.interop-test]
            [hfn.native-test]
            [hfn.scenarios-test]
            [hfn.sodium-test]
            [hfn.test-util :refer [drivers]]
            [hfn.vectors-test]
            [hfn.xwing-rebuild-test]
            [nacljc.core :as na]))

(def ^:private all
  '[hfn.bindgen-test hfn.flightdeck-test hfn.native-test hfn.vectors-test
    hfn.scenarios-test hfn.interop-test hfn.sodium-test hfn.xwing-rebuild-test])

(defn -main
  "Run the named test namespaces, or all of them."
  [& nss]
  (println (str (if-let [bb (System/getProperty "babashka.version")] (str "Babashka " bb) (str "JVM Clojure " (clojure-version)))
                ", libsodium " (na/libsodium-version) ", FlightDeck backend " (fd/implementation)
                ", C drivers in " drivers))
  (let [result (apply t/run-tests (or (seq (map symbol nss)) all))]
    (System/exit (if (t/successful? result) 0 1))))
