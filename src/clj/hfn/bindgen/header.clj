(ns hfn.bindgen.header
  "A C header as EDN: the facts that its declarations state (functions,
   parameter names and types, enum values), read from clang's syntax tree.
   What a header says only in comments belongs in a hand-written rules file:
   see hfn.bindgen."
  (:require [cheshire.core :as json]
            [clojure.java.shell :as sh]
            [clojure.string :as str]))

(defn- parse-type
  "\"const uint8_t *\" -> [:pointer :uint8_t :const], \"size_t\" -> :size_t"
  [s]
  (let [[_ const base stars] (re-matches #"(const )?(?:struct |enum )?([\w ]+?) ?(\**)" s)]
    (case stars
      ""  (keyword (str/replace base " " "-"))
      "*" (cond-> [:pointer (keyword (str/replace base " " "-"))] const (conj :const))
      (throw (ex-info (str "hfn: can't describe the C type " (pr-str s)) {:type ::unsupported-type :c-type s})))))

(defn- function [node]
  [(symbol (:name node))
   {:returns (parse-type (str/trim (first (str/split (get-in node [:type :qualType]) #"\("))))
    :params  (vec (for [p (:inner node) :when (= "ParmVarDecl" (:kind p))]
                    [(symbol (:name p)) (parse-type (get-in p [:type :qualType]))]))}])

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
  "The declarations in header file path whose names start with prefix."
  [path prefix]
  (let [{:keys [exit out err]} (sh/sh "clang" "-x" "c" "-std=c11" "-fsyntax-only"
                                      "-Xclang" "-ast-dump=json" path)
        _     (when-not (zero? exit)
                (throw (ex-info (str "hfn: clang failed: " err) {:type ::clang-failed})))
        nodes (filter #(some-> (:name %) (str/starts-with? prefix)) (:inner (json/parse-string out true)))
        kind  (fn [k] (filter #(= k (:kind %)) nodes))]
    {:enums     (into (sorted-map) (map enum) (kind "EnumDecl"))
     :functions (into (sorted-map) (map function) (kind "FunctionDecl"))}))

(defn render
  "The description as EDN text, one declaration per line."
  [{:keys [enums functions]} header]
  (let [block (fn [m] (str/join "\n  " (map (fn [[k v]] (str (pr-str k) " " (pr-str v))) m)))]
    (str ";; GENERATED from " header " by `bb gen:api`. Don't edit: see flightdeck.rules.edn.\n"
         "{:enums\n {" (block enums) "}\n :functions\n {" (block functions) "}}\n")))

(def ^:private header "third_party/c-flightdeck/src/flightdeck.h")
(def ^:private target "src/clj/hfn/flightdeck.api.edn")

(defn -main
  "Write the API file, or with \"check\" only compare it with the header."
  [& [mode]]
  (let [text (render (describe header "flightdeck") "flightdeck.h")]
    (cond
      (not= mode "check")    (do (spit target text) (println "wrote" target))
      (= text (slurp target)) (println target "matches the header")
      :else (do (println target "is out of date: run `bb gen:api` and review the diff") (System/exit 1)))))
