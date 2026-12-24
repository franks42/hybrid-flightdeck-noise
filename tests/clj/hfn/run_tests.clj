(ns hfn.run-tests
  (:require [clojure.test :as t]
            [hfn.flightdeck :as fd]
            [hfn.flightdeck-test]
            [hfn.scenarios-test]
            [hfn.vectors-test]
            [nacljc.core :as na]))

(defn -main [& _]
  (println (str (if-let [bb (System/getProperty "babashka.version")] (str "Babashka " bb) (str "JVM Clojure " (clojure-version)))
                ", libsodium " (na/libsodium-version) ", FlightDeck backend " (fd/implementation)))
  (let [{:keys [fail error]} (t/run-tests 'hfn.flightdeck-test 'hfn.vectors-test 'hfn.scenarios-test)]
    (System/exit (if (pos? (+ fail error)) 1 0))))
