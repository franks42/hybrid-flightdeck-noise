(ns hfn.test-util)

(def drivers
  "Where the C drivers are. `make test-asan` points this at sanitized builds."
  (or (System/getenv "HFN_DRIVERS") "build"))

(defn hex [bs] (apply str (map #(format "%02x" (bit-and % 0xff)) bs)))
(defn unhex [s]
  (byte-array (map (fn [[a b]] (unchecked-byte (Integer/parseInt (str a b) 16))) (partition 2 s))))
(defn utf8 [^String s] (.getBytes s "UTF-8"))
(defn text [^bytes bs] (String. bs "UTF-8"))

(defn error-type
  "The :type of the ex-info that f throws, or :no-throw."
  [f]
  (try (f) :no-throw
       (catch clojure.lang.ExceptionInfo e (:type (ex-data e)))))

(defn flip
  "A copy of bs with one bit flipped at offset off."
  [^bytes bs off]
  (let [c (aclone bs)] (aset-byte c off (unchecked-byte (bit-xor (aget c off) 1))) c))
