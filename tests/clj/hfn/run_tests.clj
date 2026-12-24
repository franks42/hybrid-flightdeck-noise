(ns hfn.run-tests
  (:require [clojure.test :as t]
            [hfn.bindgen-test :as bindgen-test]
            [hfn.flightdeck :as fd]
            [hfn.flightdeck-test]
            [hfn.interop-test]
            [hfn.native-test]
            [hfn.scenarios-test]
            [hfn.vectors-test]
            [nacljc.core :as na]))

(defn- run-port-tests []
  (t/run-tests 'hfn.flightdeck-test 'hfn.native-test 'hfn.vectors-test 'hfn.scenarios-test 'hfn.interop-test))

(defn -main [& _]
  (println (str (if-let [bb (System/getProperty "babashka.version")] (str "Babashka " bb) (str "JVM Clojure " (clojure-version)))
                ", libsodium " (na/libsodium-version) ", FlightDeck backend " (fd/implementation)))
  (let [results [(do (println "\n=== hand-written binding") (run-port-tests))
                 (do (println "\n=== generated binding")
                     (bindgen-test/with-generated-binding run-port-tests))
                 (do (println "\n=== the generator") (t/run-tests 'hfn.bindgen-test))]]
    (System/exit (if (every? t/successful? results) 0 1))))
