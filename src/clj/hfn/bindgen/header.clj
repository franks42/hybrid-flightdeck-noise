(ns hfn.bindgen.header
  "A C header as EDN: the facts that its declarations state (functions,
   parameter names, types, array sizes and nonnull, enum values), read with
   clang. What a header says only in comments belongs in a hand-written rules
   file: see hfn.bindgen.

   Functions come from clang's printed declarations: unlike its JSON tree, they
   keep the size of a parameter such as ct[crypto_kem_xwing_CIPHERTEXTBYTES],
   as a number, and the arguments of nonnull."
  (:require [cheshire.core :as json]
            [clojure.edn :as edn]
            [clojure.java.shell :as sh]
            [clojure.string :as str]))

(defn- clang [path flags print-flag]
  (let [{:keys [exit out err]} (apply sh/sh "clang" "-x" "c" "-std=c11" "-fsyntax-only"
                                      (concat flags ["-Xclang" print-flag path]))]
    (when-not (zero? exit)
      (throw (ex-info (str "hfn: clang failed: " err) {:type ::clang-failed})))
    out))

(defn- base-type [s] (keyword (str/replace s " " "-")))

(defn- parse-param
  "\"const uint8_t *key\" -> [key [:pointer :uint8_t :const]]
   \"unsigned char ct[1120]\" -> [ct [:pointer :unsigned-char 1120]]"
  [s]
  (let [[_ const base stars nam size]
        (re-matches #"(const )?(?:struct |enum )?([\w ]+?) ?(\**)(?:const )?(\w+)(?:\[(\d+)\])?" s)]
    (when (or (nil? base) (< 1 (count stars)))
      (throw (ex-info (str "hfn: can't describe the C parameter " (pr-str s)) {:type ::unsupported-type :param s})))
    [(symbol nam)
     (if (or (seq stars) size)
       (cond-> [:pointer (base-type base)] const (conj :const) size (conj (parse-long size)))
       (base-type base))]))

(defn- parse-function
  "One printed declaration as [name description], or nil for anything else."
  [line]
  (when-let [[_ returns stars nam params attributes]
             (re-matches #"(?:__attribute__\(\(visibility\(\"default\"\)\)\) )?((?:const )?[\w ]+?) ?(\*?)(\w+)\(([^()]*)\)(.*);" line)]
    (delay
      (let [params   (if (= "void" params) [] (mapv parse-param (str/split params #", ")))
            [nn arg] (re-find #"nonnull(?:\(([\d, ]+)\))?" attributes)
            non-null (cond arg (mapv #(first (nth params (dec (parse-long %)))) (str/split arg #", "))
                           nn  (vec (for [[n t] params :when (vector? t)] n)))]
        [(symbol nam)
         (cond-> {:returns (let [const (str/starts-with? returns "const ")
                                 base  (base-type (str/replace returns #"^const " ""))]
                             (if (seq stars) (cond-> [:pointer base] const (conj :const)) base))
                  :params  params}
           non-null (assoc :non-null non-null))]))))

(defn- enum
  "Constant -> value; a constant without a value is one more than the last."
  [node]
  [(keyword (:name node))
   (->> (:inner node)
        (filter #(= "EnumConstantDecl" (:kind %)))
        (reduce (fn [[m nxt] c]
                  (let [v (or (some-> c :inner first :value parse-long) nxt)]
                    [(assoc m (symbol (:name c)) v) (inc v)]))
                [(sorted-map) 0])
        first)])

(defn describe
  "The declarations in header file path whose names satisfy wanted?."
  [path flags wanted?]
  (let [enums (filter #(and (= "EnumDecl" (:kind %)) (:name %) (wanted? (:name %)))
                      (:inner (json/parse-string (clang path flags "-ast-dump=json") true)))]
    {:enums     (into (sorted-map) (map enum) enums)
     :functions (into (sorted-map)
                      (for [line (str/split-lines (clang path flags "-ast-print"))
                            :let  [[_ nam] (re-find #"(\w+)\([^()]*\)[^()]*(?:\(.*)?;$" (str/replace line #"^__attribute__\(\(.*?\)\)\) " ""))]
                            :when (and nam (wanted? nam))
                            :let  [f (parse-function line)]
                            :when f]
                        @f))}))

(defn render
  "The description as EDN text, one declaration per line."
  [{:keys [enums functions]} header rules]
  (let [block (fn [m] (str/join "\n  " (map (fn [[k v]] (str (pr-str k) " " (pr-str v))) m)))]
    (str ";; GENERATED from " header " by `bb gen:api`. Don't edit: see " rules ".\n"
         "{:enums\n {" (block enums) "}\n :functions\n {" (block functions) "}}\n")))

(defn- flightdeck []
  {:target "src/clj/hfn/flightdeck.api.edn"
   :text   (render (describe "third_party/c-flightdeck/src/flightdeck.h" [] #(str/starts-with? % "flightdeck"))
                   "flightdeck.h" "flightdeck.rules.edn")})

(defn- sodium
  "Of libsodium's 700 or so functions, only those that the rules in
   path.rules.edn use."
  [path]
  (let [cflags (str/trim (:out (sh/sh "pkg-config" "--cflags" "libsodium")))
        rules  (edn/read-string (slurp (str path ".rules.edn")))
        used   (into #{} (map str) (keep :c (concat (vals (:operations rules)) (filter map? (vals (:constants rules))))))]
    {:target (str path ".api.edn")
     :text   (render (describe (str (subs cflags 2) "/sodium.h") [cflags] used) "sodium.h" (str (last (str/split path #"/")) ".rules.edn"))}))

(defn -main
  "Write the API files, or with \"check\" only compare them with the headers."
  [& [mode]]
  (doseq [{:keys [target text]} [(flightdeck) (sodium "tests/clj/hfn/sodium") (sodium "experiments/xwing/hfn/xwing_rebuild")]]
    (cond
      (not= mode "check")     (do (spit target text) (println "wrote" target))
      (= text (slurp target)) (println target "matches the header")
      :else (do (println target "is out of date: run `bb gen:api` and review the diff") (System/exit 1)))))
