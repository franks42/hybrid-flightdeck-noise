(ns hfn.flightdeck-gen
  "The same binding as hfn.flightdeck, generated from flightdeck.api.edn and
   flightdeck.rules.edn by hfn.bindgen instead of written by hand. The tests
   run the whole port on both."
  (:require [hfn.bindgen :as bindgen]
            [hfn.flightdeck :as by-hand]))

(def ^:private b
  (bindgen/load-binding @#'by-hand/lib "hfn/flightdeck.api.edn" "hfn/flightdeck.rules.edn"))

(def deck        (bindgen/operation b 'deck))
(def clone       (bindgen/operation b 'clone))
(def absorb!     (bindgen/operation b 'absorb!))
(def duplex!     (bindgen/operation b 'duplex!))
(def duplex-key! (bindgen/operation b 'duplex-key!))
(def key-halves  (bindgen/operation b 'key-halves))
(def bo          (bindgen/operation b 'bo))
(def bo-absorb!  (bindgen/operation b 'bo-absorb!))
(def encrypt!    (bindgen/operation b 'encrypt!))
(def decrypt!    (bindgen/operation b 'decrypt!))
(def destroy!    (bindgen/operation b 'destroy!))

(bindgen/document! b 'hfn.flightdeck-gen)
