(ns hfn.socket-demo
  "The handshake between two processes, on 127.0.0.1 only, with an attacker in
   between. A learning demo, NOT for real data.

   Alice puts a payment order in message 1. Bob can read it at once, but it isn't
   authenticated yet: anyone can replay or forge a message 1. So he pays only when
   Alice's first transport message decrypts. He also counts what he would have paid
   without that rule.

   bb demo          the whole story, checked
   bb demo:bob, bb demo:alice, bb demo:mallory    the same by hand, in three terminals"
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [hfn.core :as hfn]
            [hfn.flightdeck :as fd]
            [nacljc.core :as na])
  (:import (java.io DataInputStream DataOutputStream EOFException IOException)
           (java.net InetAddress ServerSocket Socket)
           (java.util HexFormat)))

(def bob-port 7100)
(def mallory-port 7101)

;; ---------------------------------------------------------------------------
;; Frames on a socket: a 4-byte length, then that many bytes
;; ---------------------------------------------------------------------------

(def ^:private max-frame 65536)
(def ^:private timeout-ms 5000)

;; Never InetAddress/getLocalHost, or no address at all: those can be reached from outside.
(defn- loopback [] (InetAddress/getByName "127.0.0.1"))

(defn- listen [port] (ServerSocket. port 50 (loopback)))

(defn- connect [port]
  (doto (Socket. ^InetAddress (loopback) (int port)) (.setSoTimeout timeout-ms)))

(defn- send! [^Socket s ^bytes frame]
  (doto (DataOutputStream. (.getOutputStream s))
    (.writeInt (count frame))
    (.write frame)
    (.flush)))

(defn- receive!
  "The next frame, or nil if the other side has closed the connection."
  [^Socket s]
  (let [in (DataInputStream. (.getInputStream s))]
    (when-let [n (try (.readInt in) (catch EOFException _ nil))]
      ;; the length comes from anyone at all: check it before allocating
      (when-not (<= 0 n max-frame) (throw (IOException. (str "bad frame length " n))))
      (let [frame (byte-array n)]
        (try (.readFully in frame)
             (catch EOFException _ (throw (IOException. "the connection ended within a frame"))))
        frame))))

;; ---------------------------------------------------------------------------
;; Keys. KK means that both sides know each other's public key in advance: here,
;; from files. Mallory reads only the public ones.
;; ---------------------------------------------------------------------------

(def ^:private dir (io/file "build" "socket-demo"))
(defn- key-file [who what] (io/file dir (str (name who) "." what)))
(defn- hex [bs] (.formatHex (HexFormat/of) bs))
(defn- read-hex [file] (.parseHex (HexFormat/of) (slurp file)))
(defn- utf8 [^String s] (.getBytes s "UTF-8"))
(defn- text [^bytes bs] (String. bs "UTF-8"))

(defn make-keys!
  "Key files for Alice and Bob, unless they exist."
  []
  (.mkdirs dir)
  (doseq [who [:alice :bob]
          :let [file (key-file who "secret")]
          :when (not (.exists file))]
    (let [seed (na/random-bytes 32)]
      (.createNewFile file)
      (doto file
        (.setReadable false false) (.setReadable true true)
        (.setWritable false false) (.setWritable true true))
      (spit file (hex seed))
      (spit (key-file who "public") (hex (na/xwing-public-key seed))))))

(defn- public-key [who] (read-hex (key-file who "public")))

(defn- with-handshake
  "Call (f handshake) as `who`; its keys are gone afterwards."
  [role who peer f]
  (na/with-secret [sk (na/secret-import! (read-hex (key-file who "secret")))]
    (let [hs (hfn/init role {:pk (public-key who) :sk sk :peer-pk (public-key peer)})]
      (try (f hs) (finally (hfn/wipe! hs))))))

(defn- say [who & words]
  (locking *out* (println (str (format "%-9s" (str (name who) ":")) (str/join " " words))) (flush)))

;; ---------------------------------------------------------------------------
;; Bob, the responder
;; ---------------------------------------------------------------------------

(defn- serve-session
  "The payment order is only acted on in here, after the first message decrypts."
  [session ledger order socket]
  (loop [proven? false]
    (when-let [frame (receive! socket)]
      (let [message (text (hfn/session-decrypt! session frame))]
        (when-not proven?
          (say :bob "PROVEN, this is Alice, now. Paying:" (pr-str order))
          (swap! ledger update :paid conj order))
        (say :bob "message:" (pr-str message))
        (send! socket (hfn/session-encrypt! session (utf8 (str "got it: " message)))))
      (recur true))))

(defn- serve [ledger ^Socket socket]
  (with-handshake :responder :bob :alice
    (fn [hs]
      (when-let [m1 (receive! socket)]
        (let [order (text (hfn/read-message1! hs m1))]
          (say :bob "message 1 says" (pr-str order) "- NOT authenticated, so not paying yet")
          (swap! ledger update :careless conj order)
          (send! socket (hfn/write-message2! hs (utf8 "hello Alice, prove that it's you")))
          (let [session (hfn/split! hs)]
            (try (serve-session session ledger order socket)
                 (finally (hfn/session-wipe! session)))))))))

(defn- report [ledger]
  (let [{:keys [paid careless]} @ledger]
    (say :bob "paid" (count paid) "- acting on message 1 would have paid" (count careless))))

(defn bob
  "Serve until stopped. One thread per connection."
  [port]
  (make-keys!)
  (let [ledger (atom {:paid [] :careless []})]
    (with-open [server (listen port)]
      (say :bob "listening on 127.0.0.1 port" (.getLocalPort server))
      (while true
        (let [socket (.accept server)]
          (future
            (with-open [socket (doto socket (.setSoTimeout timeout-ms))]
              (try (serve ledger socket)
                   (catch Exception e
                     (say :bob "REFUSED:" (if (= ::fd/auth-failed (:type (ex-data e)))
                                            "that doesn't decrypt, so it isn't from Alice"
                                            (ex-message e))))))
            (report ledger)))))))

;; ---------------------------------------------------------------------------
;; Alice, the initiator
;; ---------------------------------------------------------------------------

(defn alice
  "Send an order in message 1, prove who she is, and send some messages."
  [port order & messages]
  (make-keys!)
  (with-open [socket (connect port)]
    (with-handshake :initiator :alice :bob
      (fn [hs]
        (say :alice "message 1, with the order" (pr-str order))
        (send! socket (hfn/write-message1! hs (utf8 order)))
        (let [m2 (or (receive! socket) (throw (IOException. "Bob hung up")))]
          (say :alice "message 2, this is Bob:" (pr-str (text (hfn/read-message2! hs m2)))))
        (let [session (hfn/split! hs)]
          (try
            (doseq [m (or (seq messages) ["yes, it's me"])]
              (send! socket (hfn/session-encrypt! session (utf8 m)))
              (let [reply (or (receive! socket) (throw (IOException. "Bob hung up")))]
                (say :alice "Bob answers" (pr-str (text (hfn/session-decrypt! session reply))))))
            (finally (hfn/session-wipe! session))))))))

;; ---------------------------------------------------------------------------
;; Mallory, who owns the network and knows the public keys
;; ---------------------------------------------------------------------------

(def ^:private recording (io/file dir "recorded-message-1"))

(defn- flip-last-byte [^bytes frame]
  (let [out (aclone frame), i (dec (count out))]
    (aset-byte out i (unchecked-byte (bit-xor 1 (aget out i))))
    out))

(defn- relay-connection
  "Pass frames on, both ways. Records message 1; if tamper?, changes the frame after it."
  [^Socket from-alice to-port tamper?]
  (with-open [alice from-alice
              bob   (connect to-port)]
    (let [back (future (try (while (when-let [f (receive! bob)] (send! alice f) true))
                            (catch IOException _ nil)
                            (finally (.close alice))))]
      (try
        (loop [n 1]
          (when-let [frame (receive! alice)]
            (when (= n 1)
              (spit recording (hex frame))
              (say :mallory "recorded message 1," (count frame) "bytes"))
            (when (and tamper? (= n 2)) (say :mallory "flipping one bit of Alice's first transport message"))
            (send! bob (if (and tamper? (= n 2)) (flip-last-byte frame) frame))
            (recur (inc n))))
        (catch IOException _ nil))
      (.close bob)
      @back)))

(defn relay
  "Listen between Alice and Bob until stopped. on-port gets the port number."
  [port to-port tamper? on-port]
  (make-keys!)
  (with-open [server (listen port)]
    (on-port (.getLocalPort server))
    (while true
      (relay-connection (doto (.accept server) (.setSoTimeout timeout-ms)) to-port @tamper?))))

(defn- attack
  "Send a message 1, then try to go on without Alice's secret key."
  [port m1]
  (with-open [socket (connect port)]
    (send! socket m1)
    (if-let [m2 (receive! socket)]
      (do (say :mallory "Bob took it, and sent message 2:" (count m2) "bytes that I can't read")
          (say :mallory "guessing a transport message")
          (send! socket (na/random-bytes 50))
          (say :mallory (if (try (receive! socket) (catch IOException _ nil)) "it worked?!" "Bob hung up")))
      (say :mallory "Bob refused message 1"))))

(defn replay [port]
  (when-not (.exists recording) (throw (ex-info "nothing recorded yet: let Alice talk through the relay first" {})))
  (say :mallory "REPLAY of the recorded message 1")
  (attack port (read-hex recording)))

(defn forge
  "Message 1 needs no secret of Alice's: only the two public keys go into it."
  [port order]
  (say :mallory "FORGERY of a message 1 from Alice, with only the public keys:" (pr-str order))
  (na/with-secret [any-key (na/secret-random 32)]
    (let [hs (hfn/init :initiator {:pk (public-key :alice) :sk any-key :peer-pk (public-key :bob)})]
      (attack port (try (hfn/write-message1! hs (utf8 order)) (finally (hfn/wipe! hs)))))))

(defn mallory [& [what order]]
  (make-keys!)
  (case what
    (nil "relay" "tamper") (relay mallory-port bob-port (delay (= what "tamper"))
                                  #(say :mallory "between Alice and Bob, on 127.0.0.1 port" %))
    "replay" (replay bob-port)
    "forge"  (forge bob-port (or order "pay Mallory 1000"))
    (throw (ex-info "bb demo:mallory [relay | tamper | replay | forge [order]]" {}))))

;; ---------------------------------------------------------------------------
;; The whole story: Bob and Alice are processes of their own
;; ---------------------------------------------------------------------------

(defn- bb
  "Start a bb task; its output is printed, and collected in the atom `lines`."
  [lines & args]
  (let [exe     (or (.orElse (.command (.info (java.lang.ProcessHandle/current))) nil) "bb")
        process (.start (doto (ProcessBuilder. ^java.util.List (into [exe] (map str) args))
                          (.redirectErrorStream true)))]
    {:process process
     :reader  (future (with-open [r (io/reader (.getInputStream process))]
                        (doseq [line (line-seq r)]
                          (locking *out* (println line) (flush))
                          (swap! lines conj line))))}))

(defn- await-line
  "The first line that matches, from index `from`; nil if there is none in time."
  [lines from re]
  (let [end (+ (System/currentTimeMillis) 15000)]
    (loop []
      (or (first (filter #(re-find re %) (drop from @lines)))
          (when (< (System/currentTimeMillis) end) (Thread/sleep 10) (recur))))))

(defn story
  "Run it all, and check what Bob did. Returns the number of surprises."
  []
  (make-keys!)
  (let [lines    (atom [])
        failures (atom 0)
        tamper?  (atom false)
        bob      (bb lines "demo:bob" 0)
        title    (fn [s] (locking *out* (println (str "\n== " s)) (flush)))
        ;; run an act, then see what Bob reports at the end of the connection
        act      (fn [what f paid careless]
                   (title what)
                   (let [from (count @lines)
                         _    (f)
                         line (await-line lines from #"^bob: +paid")
                         want (str "paid " paid " - acting on message 1 would have paid " careless)
                         ok?  (boolean (and line (str/ends-with? line want)))]
                     (when-not ok? (swap! failures inc))
                     (println (if ok? "ok" (str "UNEXPECTED: wanted \"" want "\"")))))]
    (try
      (let [port    (some->> (await-line lines 0 #"listening") (re-find #"\d+$") parse-long)
            _       (when-not port (throw (ex-info "Bob didn't start" {})))
            m-port  (promise)
            _       (future (relay 0 port tamper? #(deliver m-port %)))
            alice   (fn [& args]
                      (let [{:keys [process reader]} (apply bb lines "demo:alice" @m-port args)]
                        (.waitFor ^Process process) @reader))]
        (act "Alice pays Carol. Mallory only listens" #(alice "pay Carol 10" "yes, it's me" "bye") 1 1)
        (act "Mallory replays Alice's message 1" #(replay port) 1 2)
        (act "Mallory forges a message 1" #(forge port "pay Mallory 1000") 1 3)
        (act "Mallory changes one bit of Alice's proof"
             #(do (reset! tamper? true) (alice "pay Dave 20") (reset! tamper? false)) 1 4)
        (act "Alice again, undisturbed" #(alice "pay Dave 20") 2 5))
      (println (str "\n" (if (zero? @failures) "all as expected" (str @failures " surprises"))))
      @failures
      (finally (.destroy ^Process (:process bob))))))

(defn -main [& [who & args]]
  (try
    (let [port #(if % (parse-long %) %2)]
      (case who
        nil       (let [n (story)] (shutdown-agents) (System/exit (min n 1)))
        "bob"     (bob (port (first args) bob-port))
        "alice"   (apply alice (port (first args) mallory-port) (or (next args) ["pay Carol 10"]))
        "mallory" (apply mallory args)))
    (shutdown-agents)
    (catch Exception e
      (say (or who :demo) "stopped:" (ex-message e))
      (System/exit 1))))
