; nftables highlights (nvim-treesitter flavor)
; Later patterns take precedence over earlier ones.
(identifier) @variable

; Generic statement heads
(property . (identifier) @property)
(command . (identifier) @keyword)

; Declaration names
(table_declaration name: (_) @module)
(chain_declaration name: (_) @function)
(chain_declaration table: (_) @module)
(set_declaration name: (_) @constant)
(map_declaration name: (_) @constant)
(flowtable_declaration name: (_) @constant)
(object_declaration name: (_) @constant)
[(set_declaration table: (_) @module) (map_declaration table: (_) @module)
 (flowtable_declaration table: (_) @module) (object_declaration table: (_) @module)]
(define_declaration name: (identifier) @constant.macro)
(undefine_statement name: (identifier) @constant.macro)

; jump/goto targets (the verdict keyword itself is re-captured below)
(_ (identifier) @_verdict . (identifier) @function
  (#any-of? @_verdict "jump" "goto"))

; Keyword classes (identifiers are not reserved in nft)
((identifier) @type
 (#any-of? @type
  "ipv4_addr" "ipv6_addr" "ether_addr" "inet_proto" "inet_service" "ifname" "verdict"
  "ct_state" "ct_status" "ct_dir" "ct_label" "icmp_type" "icmpv6_type" "icmpx_code" "icmp_code"
  "icmpv6_code" "tcp_flag" "pkt_type" "arp_op" "ether_type" "ifindex" "iface_type" "realm"
  "uid" "gid" "string" "integer" "boolean" "dccp_pkttype" "cgroupsv2" "ipsec_proto"))
((identifier) @property
 (#any-of? @property
  "saddr" "daddr" "sport" "dport" "iif" "oif" "iifname" "oifname" "iiftype" "oiftype" "mark"
  "state" "status" "protocol" "nexthdr" "l4proto" "length" "ttl" "hoplimit" "dscp" "version"
  "hdrlength" "id" "frag-off" "checksum" "sequence" "ackseq" "doff" "window" "urgptr" "option"
  "maxseg" "mss" "wscale" "sack-perm" "sack" "timestamp" "pkttype" "skuid" "skgid" "nftrace"
  "rtclassid" "cpu" "cgroup" "iifgroup" "oifgroup" "secpath" "ibrname" "obrname" "ibridgename"
  "obridgename" "l3proto" "zone" "count" "reply" "direction" "expiration" "helper" "label"
  "bytes" "packets" "avgpkt" "event" "day" "hour" "time" "code" "operation" "htype" "ptype"
  "hlen" "plen" "sha" "tha" "spa" "tpa" "vid" "pcp" "dei" "cfi" "gateway" "flowlabel" "tclass"
  "reserved" "mtu" "classid" "nexthop" "transparent" "wildcard" "sdif" "sdifname" "spi" "reqid"
  "vtag"))
((identifier) @constant
 (#any-of? @constant
  "established" "related" "new" "invalid" "untracked" "expected" "seen-reply" "assured"
  "confirmed" "dying" "filter" "nat" "route" "input" "output" "forward" "prerouting"
  "postrouting" "ingress" "egress" "srcnat" "dstnat" "mangle" "raw" "security" "out" "host"
  "unicast" "broadcast" "multicast" "other" "local" "any" "all" "fin" "syn" "rst" "psh" "ack"
  "urg" "ecn" "cwr" "admin-prohibited" "port-unreachable" "host-unreachable" "net-unreachable"
  "prot-unreachable" "no-route" "addr-unreachable" "echo-request" "echo-reply"
  "destination-unreachable" "time-exceeded" "parameter-problem" "router-advertisement"
  "router-solicitation" "nd-router-advert" "nd-router-solicit" "nd-neighbor-solicit"
  "nd-neighbor-advert" "nd-redirect" "packet-too-big" "mld-listener-query"
  "mld-listener-report" "emerg" "alert" "crit" "err" "warn" "notice" "info" "debug" "audit"
  "original"))
((identifier) @constant
 (#match? @constant "^([kmg]?bytes|packets)(/(second|minute|hour|day|week))?$"))
((identifier) @constant
 (#any-of? @constant "second" "minute" "hour" "day" "week"))
((identifier) @boolean
 (#any-of? @boolean
  "exists" "missing" "true" "false"))
((identifier) @keyword.operator
 (#any-of? @keyword.operator
  "and" "or" "xor" "not" "lshift" "rshift" "eq" "ne" "lt" "gt" "le" "ge"))
((identifier) @keyword
 (#any-of? @keyword
  "type" "typeof" "hook" "priority" "policy" "device" "devices" "flags" "timeout" "size"
  "elements" "comment" "auto-merge" "gc-interval" "to" "with" "prefix" "level" "rate" "over"
  "burst" "until" "mod" "map" "vmap" "set" "name" "offset" "at" "position" "handle" "index"
  "table" "chain" "rule" "rules" "ruleset" "element" "sets" "maps" "flowtables" "counters"
  "quotas" "limits" "meters" "chains" "tables" "add" "create" "insert" "replace" "delete"
  "destroy" "flush" "list" "reset" "rename" "monitor" "export" "import" "describe" "get"
  "update" "persistent" "random" "fully-random" "bypass" "fanout" "num" "by" "seed" "inc"
  "offload" "dynamic" "interval" "constant" "memory" "performance" "group" "snaplen"
  "queue-threshold" "family" "netmask" "define" "include"))
((identifier) @type.builtin
 (#any-of? @type.builtin
  "ip" "ip6" "inet" "arp" "bridge" "netdev" "ether" "vlan" "tcp" "udp" "udplite" "sctp" "dccp"
  "icmp" "icmpv6" "icmpx" "igmp" "ah" "esp" "comp" "ct" "meta" "fib" "rt" "ipsec" "osf"
  "exthdr" "hbh" "rt0" "rt2" "srh" "frag" "dst" "mh" "th" "ih" "ll" "nh" "socket" "tunnel"
  "gre" "gretap" "vxlan" "geneve" "xfrm" "cgroupv2" "numgen" "jhash" "symhash" "dup" "fwd"))
((identifier) @function.builtin
 (#any-of? @function.builtin
  "counter" "log" "limit" "quota" "masquerade" "snat" "dnat" "redirect" "notrack" "tproxy"
  "synproxy" "meter" "flow" "flowtable" "queue" "secmark"))
((identifier) @constant.builtin
 (#any-of? @constant.builtin
  "accept" "drop" "reject" "continue" "return" "jump" "goto"))

; Structural keywords
[
  "table" "chain" "set" "map" "flowtable"
  "counter" "quota" "limit" "secmark" "synproxy"
  "ct" "helper" "timeout" "expectation"
  "define" "redefine" "undefine"
] @keyword

"include" @keyword.import

(family) @type.builtin

; Literals
(variable) @variable.builtin
(set_reference) @label
(string) @string
[(number) (time)] @number
[(ipv4_address) (ipv6_address) (mac_address)] @number

; Operators and punctuation
(operator) @operator
["{" "}" "(" ")" "[" "]"] @punctuation.bracket
["," ";"] @punctuation.delimiter

(comment) @comment
((comment) @keyword.directive
 (#lua-match? @keyword.directive "^#!/"))
