(ns hfn.run-tests
  (:require [clojure.test :as t]
            [hfn.bindgen-test]
            [hfn.flightdeck :as fd]
            [hfn.flightdeck-test]
            [hfn.interop-test]
            [hfn.native-test]
            [hfn.scenarios-test]
            [hfn.sodium-test]
            [hfn.vectors-test]
            [nacljc.core :as na]))

(defn -main [& _]
  (println (str (if-let [bb (System/getProperty "babashka.version")] (str "Babashka " bb) (str "JVM Clojure " (clojure-version)))
                ", libsodium " (na/libsodium-version) ", FlightDeck backend " (fd/implementation)))
  (let [result (t/run-tests 'hfn.bindgen-test 'hfn.flightdeck-test 'hfn.native-test
                            'hfn.vectors-test 'hfn.scenarios-test 'hfn.interop-test 'hfn.sodium-test)]
    (System/exit (if (t/successful? result) 0 1))))
