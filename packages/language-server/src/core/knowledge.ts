// Static knowledge about the nftables language, derived from nft(8).
// Everything that drives completion, hover and validation lives here so the
// language can be extended in one place.

export interface Doc {
  name: string;
  doc: string;
  /** Optional usage example, shown in hover. */
  example?: string;
}

export interface FieldDoc extends Doc {
  /** Known symbolic values (used for completion). */
  values?: readonly string[];
  /** If true, plain identifiers not in `values` are reported as errors. */
  strictValues?: boolean;
  /** Data type name, informational. */
  type?: string;
  /** Bitmask types accept comma lists without braces (`ct state established,related`). */
  bitmask?: boolean;
}

export interface ProtocolDoc extends Doc {
  fields: readonly FieldDoc[];
}

export const FAMILIES: readonly Doc[] = [
  { name: "ip", doc: "IPv4 address family. Default family if none is given." },
  { name: "ip6", doc: "IPv6 address family." },
  { name: "inet", doc: "Internet (IPv4 + IPv6) address family. Tables of this family see both IPv4 and IPv6 traffic." },
  { name: "arp", doc: "ARP address family, sees ARP traffic before L3 processing." },
  { name: "bridge", doc: "Bridge address family, sees traffic traversing bridges (layer 2)." },
  { name: "netdev", doc: "Netdev address family, sees all traffic at ingress/egress of a single network device." },
];
export const FAMILY_NAMES: ReadonlySet<string> = new Set(FAMILIES.map((f) => f.name));

export const HOOK_DOCS: Record<string, string> = {
  prerouting: "All packets entering the system, before the routing decision.",
  input: "Packets delivered to the local system.",
  forward: "Packets forwarded to a different host.",
  output: "Packets sent by local processes.",
  postrouting: "All packets leaving the system, after the routing decision.",
  ingress: "All packets entering the system, very early (before prerouting / layer 3).",
  egress: "All packets leaving the system through a device, very late.",
};

export const HOOKS_BY_FAMILY: Record<string, readonly string[]> = {
  ip: ["prerouting", "input", "forward", "output", "postrouting"],
  ip6: ["prerouting", "input", "forward", "output", "postrouting"],
  inet: ["prerouting", "input", "forward", "output", "postrouting", "ingress"],
  arp: ["input", "output"],
  bridge: ["prerouting", "input", "forward", "output", "postrouting"],
  netdev: ["ingress", "egress"],
};

export interface ChainTypeDoc extends Doc {
  families: readonly string[];
  hooks?: readonly string[];
}

export const CHAIN_TYPES: readonly ChainTypeDoc[] = [
  { name: "filter", doc: "Standard chain type to filter packets.", families: ["ip", "ip6", "inet", "arp", "bridge", "netdev"] },
  {
    name: "nat",
    doc: "Chains of this type perform Network Address Translation based on conntrack entries. Only the first packet of a connection traverses this chain.",
    families: ["ip", "ip6", "inet"],
    hooks: ["prerouting", "input", "output", "postrouting"],
  },
  {
    name: "route",
    doc: "If a packet traverses a chain of this type and is about to be accepted, a new route lookup is performed if relevant parts of the IP header changed.",
    families: ["ip", "ip6", "inet"],
    hooks: ["output"],
  },
];

export interface PriorityDoc extends Doc {
  value: number;
  families: readonly string[];
  hooks?: readonly string[];
}

export const PRIORITIES: readonly PriorityDoc[] = [
  { name: "raw", value: -300, families: ["ip", "ip6", "inet"], doc: "Priority -300: before conntrack." },
  { name: "mangle", value: -150, families: ["ip", "ip6", "inet"], doc: "Priority -150: mangle operations." },
  { name: "dstnat", value: -100, families: ["ip", "ip6", "inet"], hooks: ["prerouting", "output"], doc: "Priority -100: destination NAT." },
  { name: "filter", value: 0, families: ["ip", "ip6", "inet", "arp", "netdev"], doc: "Priority 0: filtering." },
  { name: "security", value: 50, families: ["ip", "ip6", "inet"], doc: "Priority 50: place after filter (e.g. SELinux)." },
  { name: "srcnat", value: 100, families: ["ip", "ip6", "inet"], hooks: ["postrouting", "input"], doc: "Priority 100: source NAT." },
  { name: "dstnat", value: -300, families: ["bridge"], hooks: ["prerouting"], doc: "Bridge priority -300: destination NAT." },
  { name: "filter", value: -200, families: ["bridge"], doc: "Bridge priority -200: filtering." },
  { name: "out", value: 100, families: ["bridge"], hooks: ["output"], doc: "Bridge priority 100: output." },
  { name: "srcnat", value: 300, families: ["bridge"], hooks: ["postrouting"], doc: "Bridge priority 300: source NAT." },
];

export const POLICIES: readonly Doc[] = [
  { name: "accept", doc: "Accept packets that reach the end of the base chain (default)." },
  { name: "drop", doc: "Drop packets that reach the end of the base chain." },
];

// ---------------------------------------------------------------------------
// Commands & declarations

export const TOP_LEVEL_KEYWORDS: readonly Doc[] = [
  { name: "table", doc: "Declare a table, the top-level container for chains, sets, maps, flowtables and stateful objects.", example: "table inet filter {\n\tchain input { ... }\n}" },
  { name: "define", doc: "Define a symbolic variable, referenced as `$name`.", example: "define wan = eth0" },
  { name: "redefine", doc: "Redefine an existing variable.", example: "redefine wan = eth1" },
  { name: "undefine", doc: "Remove a variable definition.", example: "undefine wan" },
  { name: "include", doc: "Include another file. Relative paths are resolved against the include search path (default: sysconfdir). Supports wildcards.", example: 'include "/etc/nftables.d/*.nft"' },
  { name: "flush", doc: "Flush a ruleset, table, chain, set or map.", example: "flush ruleset" },
  { name: "add", doc: "Add a table, chain, rule, set, map, element or object.", example: "add rule inet filter input tcp dport 22 accept" },
  { name: "create", doc: "Like `add`, but fails if the object already exists." },
  { name: "insert", doc: "Insert a rule at the beginning of a chain (or before a handle).", example: "insert rule inet filter input position 5 drop" },
  { name: "replace", doc: "Replace a rule by handle.", example: "replace rule inet filter input handle 5 accept" },
  { name: "delete", doc: "Delete a table, chain, rule, set, element or object." },
  { name: "destroy", doc: "Delete an object, not failing if it does not exist." },
  { name: "list", doc: "List the ruleset or objects." },
  { name: "reset", doc: "Reset stateful objects (counters, quotas, rules)." },
  { name: "rename", doc: "Rename a chain.", example: "rename chain inet filter old new" },
  { name: "chain", doc: "Declare a chain. At top level the table must be given: `chain inet filter input { ... }`." },
  { name: "set", doc: "Declare a named set." },
  { name: "map", doc: "Declare a named map." },
  { name: "flowtable", doc: "Declare a flowtable for the fastpath." },
];

export const COMMAND_VERBS: ReadonlySet<string> = new Set([
  "add", "create", "insert", "replace", "delete", "destroy", "list", "flush", "reset", "rename", "get", "monitor", "describe", "export", "import",
]);

export const COMMAND_OBJECTS: readonly Doc[] = [
  { name: "table", doc: "A table." },
  { name: "chain", doc: "A chain." },
  { name: "rule", doc: "A rule: `add rule <family> <table> <chain> <statements>`." },
  { name: "set", doc: "A named set." },
  { name: "map", doc: "A named map." },
  { name: "element", doc: "Elements of a set or map: `add element inet filter blocklist { 10.0.0.1 }`." },
  { name: "flowtable", doc: "A flowtable." },
  { name: "ruleset", doc: "The whole ruleset." },
  { name: "counter", doc: "A named counter." },
  { name: "quota", doc: "A named quota." },
  { name: "limit", doc: "A named limit." },
  { name: "ct", doc: "A conntrack helper/timeout/expectation object." },
  { name: "secmark", doc: "A secmark object." },
  { name: "synproxy", doc: "A synproxy object." },
  { name: "tables", doc: "All tables." },
  { name: "chains", doc: "All chains." },
  { name: "sets", doc: "All sets." },
  { name: "maps", doc: "All maps." },
  { name: "counters", doc: "All counters." },
];

/** Declarations allowed inside a table body. */
export const TABLE_BODY_KEYWORDS: readonly Doc[] = [
  { name: "chain", doc: "Declare a chain. Base chains (with `type ... hook ... priority ...`) are attached to netfilter hooks, regular chains are jump targets.", example: "chain input {\n\ttype filter hook input priority filter; policy drop;\n}" },
  { name: "set", doc: "Declare a named set.", example: "set allowed {\n\ttype ipv4_addr\n\tflags interval\n\telements = { 10.0.0.0/8 }\n}" },
  { name: "map", doc: "Declare a named map.", example: "map ports {\n\ttype inet_service : verdict\n}" },
  { name: "flowtable", doc: "Declare a flowtable to accelerate forwarding.", example: "flowtable ft {\n\thook ingress priority 0\n\tdevices = { eth0, eth1 }\n}" },
  { name: "counter", doc: "Declare a named counter object." },
  { name: "quota", doc: "Declare a named quota object." },
  { name: "limit", doc: "Declare a named limit object." },
  { name: "ct", doc: "Declare a conntrack helper (`ct helper`), timeout (`ct timeout`) or expectation (`ct expectation`) object." },
  { name: "secmark", doc: "Declare a secmark object." },
  { name: "synproxy", doc: "Declare a synproxy object." },
  { name: "flags", doc: "Table flags: `dormant` (table is not evaluated), `owner`, `persist`." },
  { name: "comment", doc: "Attach a comment to the table." },
  { name: "define", doc: "Define a symbolic variable." },
];

export const TABLE_FLAGS: readonly Doc[] = [
  { name: "dormant", doc: "The table is not evaluated any more (base chains are unregistered)." },
  { name: "owner", doc: "The table is owned by the creating process and removed when it exits." },
  { name: "persist", doc: "Keep an owned table after the owner process exits." },
];

export const CHAIN_BODY_KEYWORDS: readonly Doc[] = [
  { name: "type", doc: "Base chain type: `filter`, `nat` or `route`. Must be followed by `hook` and `priority`.", example: "type filter hook input priority filter; policy drop;" },
  { name: "hook", doc: "Netfilter hook the base chain is attached to." },
  { name: "priority", doc: "Base chain priority, a signed integer or a standard name (`raw`, `mangle`, `dstnat`, `filter`, `security`, `srcnat`), optionally with an offset like `filter + 10`. Lower values run first." },
  { name: "policy", doc: "Default verdict of a base chain: `accept` (default) or `drop`." },
  { name: "device", doc: "Device to attach a netdev/ingress chain to.", example: 'device "eth0"' },
  { name: "devices", doc: "Devices to attach a netdev/ingress chain to.", example: "devices = { eth0, eth1 }" },
  { name: "comment", doc: "Attach a comment to the chain." },
  { name: "define", doc: "Define a symbolic variable." },
];

export const SET_BODY_KEYWORDS: readonly Doc[] = [
  { name: "type", doc: "Data type of set elements, e.g. `ipv4_addr`, `inet_service`, or a concatenation `ipv4_addr . inet_service`. Maps use `type KEY : VALUE`." },
  { name: "typeof", doc: "Derive the element type from an expression, e.g. `typeof ip saddr . tcp dport`." },
  { name: "flags", doc: "Set flags: `constant`, `interval`, `timeout`, `dynamic`." },
  { name: "timeout", doc: "Default element timeout, e.g. `timeout 1h`." },
  { name: "gc-interval", doc: "Garbage collection interval (needs `flags timeout`)." },
  { name: "size", doc: "Maximum number of elements." },
  { name: "policy", doc: "Set selection policy: `performance` (default) or `memory`." },
  { name: "elements", doc: "Initial elements.", example: "elements = { 10.0.0.1, 10.0.0.2 }" },
  { name: "auto-merge", doc: "Automatically merge adjacent/overlapping intervals (needs `flags interval`)." },
  { name: "counter", doc: "Attach a counter to every element." },
  { name: "quota", doc: "Attach a quota to every element." },
  { name: "comment", doc: "Attach a comment to the set." },
];

export const SET_FLAGS: readonly Doc[] = [
  { name: "constant", doc: "Set content may not change while it is bound." },
  { name: "interval", doc: "Set contains intervals (prefixes, ranges)." },
  { name: "timeout", doc: "Elements can have timeouts." },
  { name: "dynamic", doc: "Set can be updated from the packet path (`add`/`update @set`)." },
];

export const SET_POLICIES: readonly Doc[] = [
  { name: "performance", doc: "Optimize for lookup speed (default)." },
  { name: "memory", doc: "Optimize for memory usage." },
];

export const FLOWTABLE_BODY_KEYWORDS: readonly Doc[] = [
  { name: "hook", doc: "Flowtable hook, always `ingress`." },
  { name: "priority", doc: "Flowtable priority." },
  { name: "devices", doc: "Devices to offload.", example: "devices = { eth0, eth1 }" },
  { name: "flags", doc: "Flowtable flags: `offload` for hardware offload." },
  { name: "counter", doc: "Enable flow counters." },
];

export const OBJECT_KINDS: ReadonlySet<string> = new Set(["counter", "quota", "limit", "secmark", "synproxy", "tunnel"]);
export const CT_OBJECT_KINDS: ReadonlySet<string> = new Set(["helper", "timeout", "expectation"]);

export const DATA_TYPES: readonly Doc[] = [
  { name: "ipv4_addr", doc: "IPv4 address (32 bit)." },
  { name: "ipv6_addr", doc: "IPv6 address (128 bit)." },
  { name: "ether_addr", doc: "Ethernet (MAC) address (48 bit)." },
  { name: "inet_proto", doc: "Internet protocol (8 bit), e.g. tcp, udp." },
  { name: "inet_service", doc: "Internet service / port number (16 bit)." },
  { name: "mark", doc: "Packet mark (32 bit)." },
  { name: "ifname", doc: "Interface name (16 byte string)." },
  { name: "iface_index", doc: "Interface index (32 bit)." },
  { name: "verdict", doc: "Verdict (map values only): accept, drop, jump chain, ..." },
  { name: "ether_type", doc: "Ethernet type." },
  { name: "nf_proto", doc: "Netfilter protocol (ipv4, ipv6)." },
  { name: "pkt_type", doc: "Packet type (host, broadcast, multicast, other)." },
  { name: "ct_state", doc: "Conntrack state bitmask." },
  { name: "ct_status", doc: "Conntrack status bitmask." },
  { name: "ct_dir", doc: "Conntrack direction." },
  { name: "ct_label", doc: "Conntrack label." },
  { name: "icmp_type", doc: "ICMP type." },
  { name: "icmp_code", doc: "ICMP code." },
  { name: "icmpv6_type", doc: "ICMPv6 type." },
  { name: "icmpv6_code", doc: "ICMPv6 code." },
  { name: "icmpx_code", doc: "Family-independent ICMP reject code." },
  { name: "tcp_flag", doc: "TCP flag bitmask." },
  { name: "dccp_pkttype", doc: "DCCP packet type." },
  { name: "arp_op", doc: "ARP operation." },
  { name: "boolean", doc: "Boolean (exists / missing)." },
  { name: "realm", doc: "Routing realm." },
  { name: "classid", doc: "Traffic control class id." },
  { name: "uid", doc: "User id." },
  { name: "gid", doc: "Group id." },
  { name: "devgroup", doc: "Device group." },
  { name: "dscp", doc: "Differentiated services code point." },
  { name: "ecn", doc: "Explicit congestion notification." },
  { name: "fib_addrtype", doc: "FIB address type." },
  { name: "cgroupsv2", doc: "cgroups v2 path." },
  { name: "time", doc: "Relative time." },
  { name: "day", doc: "Day of week." },
  { name: "hour", doc: "Hour of day." },
  { name: "integer", doc: "Generic integer." },
  { name: "string", doc: "Generic string." },
  { name: "counter", doc: "Counter object reference (map values)." },
  { name: "quota", doc: "Quota object reference (map values)." },
  { name: "limit", doc: "Limit object reference (map values)." },
  { name: "secmark", doc: "Secmark object reference (map values)." },
  { name: "ct_helper", doc: "Conntrack helper object reference (map values)." },
];
export const DATA_TYPE_NAMES: ReadonlySet<string> = new Set(DATA_TYPES.map((d) => d.name));

// ---------------------------------------------------------------------------
// Expressions

const CT_STATES = ["new", "established", "related", "invalid", "untracked"] as const;
const CT_STATUS = ["expected", "seen-reply", "assured", "confirmed", "snat", "dnat", "dying"] as const;
const TCP_FLAGS = ["fin", "syn", "rst", "psh", "ack", "urg", "ecn", "cwr"] as const;
const ICMP_TYPES = [
  "echo-reply", "destination-unreachable", "source-quench", "redirect", "echo-request", "router-advertisement",
  "router-solicitation", "time-exceeded", "parameter-problem", "timestamp-request", "timestamp-reply",
  "info-request", "info-reply", "address-mask-request", "address-mask-reply",
] as const;
const ICMPV6_TYPES = [
  "destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem", "echo-request", "echo-reply",
  "mld-listener-query", "mld-listener-report", "mld-listener-done", "mld-listener-reduction", "nd-router-solicit",
  "nd-router-advert", "nd-neighbor-solicit", "nd-neighbor-advert", "nd-redirect", "router-renumbering",
  "ind-neighbor-solicit", "ind-neighbor-advert", "mld2-listener-report",
] as const;
const L4_PROTOS = ["tcp", "udp", "udplite", "icmp", "icmpv6", "ipv6-icmp", "esp", "ah", "sctp", "dccp", "gre", "igmp", "comp", "ipip", "ipv6", "ospf", "vrrp", "pim", "l2tp"] as const;
const ETHER_TYPES = ["ip", "ip6", "arp", "vlan", "8021q", "8021ad"] as const;
const DSCP = ["cs0", "cs1", "cs2", "cs3", "cs4", "cs5", "cs6", "cs7", "af11", "af12", "af13", "af21", "af22", "af23", "af31", "af32", "af33", "af41", "af42", "af43", "ef", "le", "df", "va"] as const;
const ECN = ["not-ect", "ect1", "ect0", "ce"] as const;
const PKT_TYPES = ["host", "unicast", "broadcast", "multicast", "other"] as const;
const ARP_OPS = ["request", "reply", "rrequest", "rreply", "inrequest", "inreply", "nak"] as const;
const FIB_TYPES = ["unspec", "unicast", "local", "broadcast", "anycast", "multicast", "blackhole", "unreachable", "prohibit", "throw", "nat", "xresolve"] as const;
const DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"] as const;

const port = (name: string, dir: string): FieldDoc => ({ name, type: "inet_service", doc: `${dir} port.` });

export const PROTOCOLS: readonly ProtocolDoc[] = [
  {
    name: "ether",
    doc: "Ethernet header expression.",
    fields: [
      { name: "daddr", type: "ether_addr", doc: "Destination MAC address." },
      { name: "saddr", type: "ether_addr", doc: "Source MAC address." },
      { name: "type", type: "ether_type", doc: "EtherType.", values: ETHER_TYPES },
    ],
  },
  {
    name: "vlan",
    doc: "VLAN (802.1Q) header expression.",
    fields: [
      { name: "id", doc: "VLAN ID (VID)." },
      { name: "dei", doc: "Drop eligible indicator." },
      { name: "cfi", doc: "Canonical format indicator (deprecated alias of dei)." },
      { name: "pcp", doc: "Priority code point." },
      { name: "type", type: "ether_type", doc: "EtherType of the encapsulated protocol.", values: ETHER_TYPES },
    ],
  },
  {
    name: "arp",
    doc: "ARP header expression.",
    fields: [
      { name: "htype", doc: "ARP hardware type." },
      { name: "ptype", doc: "EtherType of the protocol." },
      { name: "hlen", doc: "Hardware address length." },
      { name: "plen", doc: "Protocol address length." },
      { name: "operation", type: "arp_op", doc: "ARP operation.", values: ARP_OPS, strictValues: true },
      { name: "saddr", doc: "Sender address: `arp saddr ip` / `arp saddr ether`." },
      { name: "daddr", doc: "Target address: `arp daddr ip` / `arp daddr ether`." },
    ],
  },
  {
    name: "ip",
    doc: "IPv4 header expression.",
    fields: [
      { name: "version", doc: "IP header version (4)." },
      { name: "hdrlength", doc: "IP header length including options." },
      { name: "dscp", type: "dscp", doc: "Differentiated services code point.", values: DSCP },
      { name: "ecn", type: "ecn", doc: "Explicit congestion notification.", values: ECN },
      { name: "length", doc: "Total packet length." },
      { name: "id", doc: "IP ID." },
      { name: "frag-off", doc: "Fragment offset (and flags)." },
      { name: "ttl", doc: "Time to live." },
      { name: "protocol", type: "inet_proto", doc: "Upper layer protocol.", values: L4_PROTOS },
      { name: "checksum", doc: "IP header checksum." },
      { name: "saddr", type: "ipv4_addr", doc: "Source address." },
      { name: "daddr", type: "ipv4_addr", doc: "Destination address." },
      { name: "option", doc: "IP option: `ip option rr|ssrr|lsrr|ra exists`." },
    ],
  },
  {
    name: "icmp",
    doc: "ICMP header expression.",
    fields: [
      { name: "type", type: "icmp_type", doc: "ICMP type.", values: ICMP_TYPES, strictValues: true },
      { name: "code", type: "icmp_code", doc: "ICMP code." },
      { name: "checksum", doc: "ICMP checksum." },
      { name: "id", doc: "ID of echo request/response." },
      { name: "sequence", doc: "Sequence number of echo request/response." },
      { name: "gateway", doc: "Gateway of redirects." },
      { name: "mtu", doc: "MTU of path MTU discovery." },
    ],
  },
  {
    name: "igmp",
    doc: "IGMP header expression.",
    fields: [
      { name: "type", doc: "IGMP type.", values: ["membership-query", "membership-report-v1", "membership-report-v2", "membership-report-v3", "leave-group"] },
      { name: "mrt", doc: "Maximum response time." },
      { name: "checksum", doc: "IGMP checksum." },
      { name: "group", doc: "Group address." },
    ],
  },
  {
    name: "ip6",
    doc: "IPv6 header expression.",
    fields: [
      { name: "version", doc: "IP header version (6)." },
      { name: "dscp", type: "dscp", doc: "Differentiated services code point.", values: DSCP },
      { name: "ecn", type: "ecn", doc: "Explicit congestion notification.", values: ECN },
      { name: "flowlabel", doc: "Flow label." },
      { name: "length", doc: "Payload length." },
      { name: "nexthdr", type: "inet_proto", doc: "Next header type (upper layer protocol).", values: L4_PROTOS },
      { name: "hoplimit", doc: "Hop limit." },
      { name: "saddr", type: "ipv6_addr", doc: "Source address." },
      { name: "daddr", type: "ipv6_addr", doc: "Destination address." },
    ],
  },
  {
    name: "icmpv6",
    doc: "ICMPv6 header expression.",
    fields: [
      { name: "type", type: "icmpv6_type", doc: "ICMPv6 type.", values: ICMPV6_TYPES, strictValues: true },
      { name: "code", type: "icmpv6_code", doc: "ICMPv6 code." },
      { name: "checksum", doc: "ICMPv6 checksum." },
      { name: "parameter-problem", doc: "Pointer to problem." },
      { name: "packet-too-big", doc: "Outbound MTU." },
      { name: "id", doc: "ID of echo request/response." },
      { name: "sequence", doc: "Sequence number of echo request/response." },
      { name: "max-delay", doc: "Maximum response delay of MLD queries." },
      { name: "taddr", doc: "Target address of ND messages." },
      { name: "daddr", doc: "Destination address of ND redirect messages." },
    ],
  },
  {
    name: "tcp",
    doc: "TCP header expression.",
    fields: [
      port("sport", "Source"),
      port("dport", "Destination"),
      { name: "sequence", doc: "Sequence number." },
      { name: "ackseq", doc: "Acknowledgement number." },
      { name: "doff", doc: "Data offset." },
      { name: "reserved", doc: "Reserved area." },
      { name: "flags", type: "tcp_flag", bitmask: true, doc: "TCP flags. Compare with a mask: `tcp flags & (syn|ack) == syn`, or `tcp flags syn / syn,ack`.", values: TCP_FLAGS, strictValues: true },
      { name: "window", doc: "Window." },
      { name: "checksum", doc: "Checksum." },
      { name: "urgptr", doc: "Urgent pointer." },
      { name: "option", doc: "TCP option: `tcp option maxseg size set rt mtu`, `tcp option sack-perm exists`." },
    ],
  },
  {
    name: "udp",
    doc: "UDP header expression.",
    fields: [port("sport", "Source"), port("dport", "Destination"), { name: "length", doc: "Total packet length." }, { name: "checksum", doc: "Checksum." }],
  },
  {
    name: "udplite",
    doc: "UDP-Lite header expression.",
    fields: [port("sport", "Source"), port("dport", "Destination"), { name: "checksum", doc: "Checksum." }],
  },
  {
    name: "sctp",
    doc: "SCTP header expression.",
    fields: [
      port("sport", "Source"),
      port("dport", "Destination"),
      { name: "vtag", doc: "Verification tag." },
      { name: "checksum", doc: "Checksum." },
      { name: "chunk", doc: "SCTP chunk: `sctp chunk data exists`." },
    ],
  },
  {
    name: "dccp",
    doc: "DCCP header expression.",
    fields: [port("sport", "Source"), port("dport", "Destination"), { name: "type", type: "dccp_pkttype", doc: "Packet type.", values: ["request", "response", "data", "ack", "dataack", "closereq", "close", "reset", "sync", "syncack"] }],
  },
  {
    name: "th",
    doc: "Raw transport header expression; matches ports of TCP, UDP, UDP-Lite, SCTP and DCCP alike (combine with `meta l4proto`).",
    fields: [port("sport", "Source"), port("dport", "Destination")],
  },
  {
    name: "ah",
    doc: "IPsec authentication header expression.",
    fields: [
      { name: "nexthdr", doc: "Next header protocol." },
      { name: "hdrlength", doc: "AH header length." },
      { name: "reserved", doc: "Reserved area." },
      { name: "spi", doc: "Security parameter index." },
      { name: "sequence", doc: "Sequence number." },
    ],
  },
  {
    name: "esp",
    doc: "IPsec encapsulating security payload header expression.",
    fields: [{ name: "spi", doc: "Security parameter index." }, { name: "sequence", doc: "Sequence number." }],
  },
  {
    name: "comp",
    doc: "IPComp header expression.",
    fields: [{ name: "nexthdr", doc: "Next header protocol." }, { name: "flags", doc: "Flags." }, { name: "cpi", doc: "Compression parameter index." }],
  },
  {
    name: "gre",
    doc: "GRE header expression.",
    fields: [{ name: "version", doc: "GRE version." }, { name: "flags", doc: "GRE flags." }, { name: "protocol", doc: "EtherType of encapsulated packet." }],
  },
  {
    name: "hbh",
    doc: "IPv6 hop-by-hop options extension header.",
    fields: [{ name: "nexthdr", doc: "Next header." }, { name: "hdrlength", doc: "Header length." }],
  },
  {
    name: "frag",
    doc: "IPv6 fragment extension header.",
    fields: [
      { name: "nexthdr", doc: "Next header." },
      { name: "reserved", doc: "Reserved." },
      { name: "frag-off", doc: "Fragment offset." },
      { name: "reserved2", doc: "Reserved." },
      { name: "more-fragments", doc: "More fragments flag." },
      { name: "id", doc: "Identification." },
    ],
  },
  {
    name: "rt",
    doc: "IPv6 routing extension header (or routing information when followed by classid/nexthop/mtu/ipsec).",
    fields: [
      { name: "nexthdr", doc: "Next header." },
      { name: "hdrlength", doc: "Header length." },
      { name: "type", doc: "Routing type." },
      { name: "seg-left", doc: "Segments left." },
      { name: "classid", doc: "Routing realm." },
      { name: "nexthop", doc: "Routing nexthop (`rt ip nexthop`, `rt ip6 nexthop`)." },
      { name: "mtu", doc: "TCP maximum segment size of the route." },
      { name: "ipsec", doc: "Route uses IPsec (`rt ipsec exists`)." },
      { name: "ip", doc: "IPv4 routing information (`rt ip nexthop`)." },
      { name: "ip6", doc: "IPv6 routing information (`rt ip6 nexthop`)." },
    ],
  },
  {
    name: "dst",
    doc: "IPv6 destination options extension header.",
    fields: [{ name: "nexthdr", doc: "Next header." }, { name: "hdrlength", doc: "Header length." }],
  },
  {
    name: "mh",
    doc: "IPv6 mobility extension header.",
    fields: [
      { name: "nexthdr", doc: "Next header." },
      { name: "hdrlength", doc: "Header length." },
      { name: "checksum", doc: "Checksum." },
      { name: "type", doc: "Mobility header type." },
      { name: "reserved", doc: "Reserved." },
    ],
  },
  {
    name: "srh",
    doc: "IPv6 segment routing header.",
    fields: [{ name: "last-entry", doc: "Last entry." }, { name: "flags", doc: "Flags." }, { name: "tag", doc: "Tag." }, { name: "sid", doc: "Segment id: `srh sid[1]`." }, { name: "seg-left", doc: "Segments left." }],
  },
];
export const PROTOCOL_MAP: ReadonlyMap<string, ProtocolDoc> = new Map(PROTOCOLS.map((p) => [p.name, p]));

export const META_KEYS: readonly FieldDoc[] = [
  { name: "length", doc: "Length of the packet in bytes." },
  { name: "nfproto", doc: "Real hook protocol family, useful in inet tables.", values: ["ipv4", "ipv6"], strictValues: true },
  { name: "l4proto", type: "inet_proto", doc: "Layer 4 protocol, skipping IPv6 extension headers.", values: L4_PROTOS },
  { name: "protocol", type: "ether_type", doc: "EtherType protocol value.", values: ETHER_TYPES },
  { name: "priority", doc: "TC packet priority." },
  { name: "mark", type: "mark", doc: "Packet mark." },
  { name: "iif", type: "iface_index", doc: "Input interface index. Fast, but the interface must exist when the rule is loaded; use `iifname` for dynamic interfaces." },
  { name: "iifname", type: "ifname", doc: "Input interface name. Supports wildcards: `iifname \"eth*\"`." },
  { name: "iiftype", doc: "Input interface type." },
  { name: "oif", type: "iface_index", doc: "Output interface index." },
  { name: "oifname", type: "ifname", doc: "Output interface name." },
  { name: "oiftype", doc: "Output interface hardware type." },
  { name: "sdif", doc: "Slave device input interface index." },
  { name: "sdifname", doc: "Slave device interface name." },
  { name: "skuid", type: "uid", doc: "UID associated with the originating socket." },
  { name: "skgid", type: "gid", doc: "GID associated with the originating socket." },
  { name: "nftrace", doc: "Packet trace flag (`meta nftrace set 1`, inspect with `nft monitor trace`)." },
  { name: "rtclassid", type: "realm", doc: "Routing realm." },
  { name: "ibrname", doc: "Input bridge interface name." },
  { name: "obrname", doc: "Output bridge interface name." },
  { name: "pkttype", type: "pkt_type", doc: "Packet type.", values: PKT_TYPES, strictValues: true },
  { name: "cpu", doc: "CPU number processing the packet." },
  { name: "iifgroup", type: "devgroup", doc: "Incoming device group." },
  { name: "oifgroup", type: "devgroup", doc: "Outgoing device group." },
  { name: "cgroup", doc: "Control group id." },
  { name: "random", doc: "Pseudo-random number." },
  { name: "ipsec", doc: "True if the packet was IPsec encrypted." },
  { name: "iifkind", doc: "Input interface kind (e.g. vrf, bridge)." },
  { name: "oifkind", doc: "Output interface kind." },
  { name: "time", doc: "Absolute time of packet reception, e.g. `meta time \"2026-01-01 10:00\"`." },
  { name: "day", type: "day", doc: "Day of week.", values: DAYS },
  { name: "hour", type: "hour", doc: "Hour of day, e.g. `meta hour \"08:00\"-\"17:00\"`." },
  { name: "secmark", doc: "Packet secmark." },
  { name: "broute", doc: "Bridge route: `meta broute set 1`." },
  { name: "secpath", doc: "Alias of ipsec (deprecated)." },
];
export const META_MAP: ReadonlyMap<string, FieldDoc> = new Map(META_KEYS.map((m) => [m.name, m]));

/** Meta keys that may be used without the `meta` prefix. */
export const UNQUALIFIED_META: ReadonlySet<string> = new Set([
  "mark", "iif", "iifname", "iiftype", "oif", "oifname", "oiftype", "skuid", "skgid", "nftrace", "rtclassid",
  "ibrname", "obrname", "pkttype", "cpu", "iifgroup", "oifgroup", "cgroup", "ipsec", "sdif", "sdifname",
]);

export const CT_KEYS: readonly FieldDoc[] = [
  { name: "state", type: "ct_state", bitmask: true, doc: "Conntrack state of the packet.", values: CT_STATES, strictValues: true, example: "ct state established,related accept" },
  { name: "direction", type: "ct_dir", doc: "Conntrack direction.", values: ["original", "reply"], strictValues: true },
  { name: "status", type: "ct_status", bitmask: true, doc: "Conntrack status.", values: CT_STATUS, strictValues: true },
  { name: "mark", type: "mark", doc: "Connection mark." },
  { name: "expiration", type: "time", doc: "Connection expiration time." },
  { name: "helper", doc: "Helper associated with the connection, e.g. `ct helper \"ftp\"`." },
  { name: "label", type: "ct_label", bitmask: true, doc: "Connection label bitmap." },
  { name: "l3proto", type: "nf_proto", doc: "Layer 3 protocol of the connection." },
  { name: "saddr", doc: "Source address of the connection for the given direction (`ct original saddr`)." },
  { name: "daddr", doc: "Destination address of the connection for the given direction." },
  { name: "protocol", type: "inet_proto", doc: "Layer 4 protocol of the connection.", values: L4_PROTOS },
  { name: "proto-src", doc: "Layer 4 source port of the connection." },
  { name: "proto-dst", doc: "Layer 4 destination port of the connection." },
  { name: "packets", doc: "Packet count seen in the given direction or both." },
  { name: "bytes", doc: "Byte count seen in the given direction or both." },
  { name: "avgpkt", doc: "Average bytes per packet." },
  { name: "zone", doc: "Conntrack zone." },
  { name: "count", doc: "Number of current connections, e.g. `ct count over 20 reject`." },
  { name: "id", doc: "Connection id." },
  { name: "event", bitmask: true, doc: "Conntrack event mask (`ct event set new,related`)." },
  { name: "timeout", doc: "Assign a ct timeout object (`ct timeout set \"name\"`)." },
  { name: "expectation", doc: "Assign a ct expectation object." },
  { name: "original", doc: "Direction qualifier: original direction." },
  { name: "reply", doc: "Direction qualifier: reply direction." },
  { name: "ip", doc: "Family qualifier for addresses." },
  { name: "ip6", doc: "Family qualifier for addresses." },
];
export const CT_MAP: ReadonlyMap<string, FieldDoc> = new Map(CT_KEYS.map((m) => [m.name, m]));

export const FIB_KEYS: readonly FieldDoc[] = [
  { name: "saddr", doc: "Perform the lookup using the source address." },
  { name: "daddr", doc: "Perform the lookup using the destination address." },
  { name: "mark", doc: "Use the packet mark in the lookup." },
  { name: "iif", doc: "Restrict the lookup to the input interface." },
  { name: "oif", doc: "Result: output interface index (0 if none), or restrict lookup." },
  { name: "oifname", doc: "Result: output interface name." },
  { name: "type", doc: "Result: address type.", values: FIB_TYPES, strictValues: true },
];

// ---------------------------------------------------------------------------
// Statements

export const VERDICTS: readonly Doc[] = [
  { name: "accept", doc: "Terminate ruleset evaluation and accept the packet. The packet may still be dropped later by another hook." },
  { name: "drop", doc: "Terminate ruleset evaluation and drop the packet immediately." },
  { name: "reject", doc: "Drop the packet and send a rejection (ICMP or TCP reset).", example: "reject with icmpx admin-prohibited\nreject with tcp reset" },
  { name: "queue", doc: "Terminate ruleset evaluation and queue the packet to userspace (NFQUEUE).", example: "queue num 0-3 fanout,bypass" },
  { name: "continue", doc: "Continue evaluation with the next rule (default behaviour)." },
  { name: "return", doc: "Return from the current chain to the calling chain (or apply the base chain policy)." },
  { name: "jump", doc: "Continue evaluation at the first rule of the target chain; returns here after `return` or the end of that chain.", example: "jump my_chain" },
  { name: "goto", doc: "Like `jump`, but does not return to this chain.", example: "goto my_chain" },
];
export const VERDICT_NAMES: ReadonlySet<string> = new Set(VERDICTS.map((v) => v.name));

export const STATEMENTS: readonly Doc[] = [
  { name: "counter", doc: "Count packets and bytes. `counter name <obj>` references a named counter.", example: "counter" },
  { name: "log", doc: "Log the packet (to the kernel log or nflog group).", example: 'log prefix "dropped: " level warn' },
  { name: "limit", doc: "Rate limit packets or bytes. Matches while below the rate (or above with `over`).", example: "limit rate 10/second burst 20 packets" },
  { name: "snat", doc: "Source NAT: rewrite the source address/port.", example: "snat to 192.0.2.1" },
  { name: "dnat", doc: "Destination NAT: rewrite the destination address/port.", example: "dnat to 10.0.0.2:8080" },
  { name: "masquerade", doc: "Source NAT to the address of the outgoing interface.", example: "oifname \"eth0\" masquerade" },
  { name: "redirect", doc: "Destination NAT to the local machine.", example: "redirect to :8080" },
  { name: "tproxy", doc: "Transparent proxy redirect.", example: "tproxy to :8080" },
  { name: "notrack", doc: "Exempt the packet from connection tracking." },
  { name: "mark", doc: "Packet mark (unqualified meta mark)." },
  { name: "dup", doc: "Duplicate the packet to another destination.", example: "dup to 10.0.0.2 device eth1" },
  { name: "fwd", doc: "Forward the packet to a device (netdev family).", example: "fwd to eth1" },
  { name: "quota", doc: "Match until a byte quota is exceeded.", example: "quota over 10 gbytes drop" },
  { name: "comment", doc: "Attach a comment to the rule.", example: 'comment "allow ssh"' },
  { name: "add", doc: "Add an element to a dynamic set from the packet path.", example: "add @blocklist { ip saddr timeout 10m }" },
  { name: "update", doc: "Add or refresh an element in a dynamic set from the packet path.", example: "update @meter { ip saddr limit rate over 10/second }" },
  { name: "delete", doc: "Delete an element from a set from the packet path." },
  { name: "set", doc: "Legacy form of `add`/`update @set`." },
  { name: "flow", doc: "Offload the flow to a flowtable.", example: "flow add @ft" },
  { name: "synproxy", doc: "SYN proxy statement.", example: "synproxy mss 1460 wscale 7 timestamp sack-perm" },
  { name: "meter", doc: "Legacy stateful per-key statement (use dynamic sets instead)." },
  { name: "last", doc: "Record the last time the rule matched." },
  { name: "xt", doc: "iptables-nft compatibility expression (not supported by native nft input)." },
];

export const EXPRESSION_KEYWORDS: readonly Doc[] = [
  { name: "meta", doc: "Packet metadata expression.", example: "meta l4proto tcp" },
  { name: "ct", doc: "Connection tracking expression/statement.", example: "ct state established,related accept" },
  { name: "fib", doc: "FIB (routing table) lookup expression.", example: "fib saddr . iif oif missing drop" },
  { name: "numgen", doc: "Number generator: `numgen inc|random mod N [offset N]`. Commonly combined with a map for load balancing.", example: "dnat to numgen random mod 2 map { 0 : 10.0.0.1, 1 : 10.0.0.2 }" },
  { name: "jhash", doc: "Jenkins hash of an expression: `jhash <expr> mod N [seed N] [offset N]`.", example: "jhash ip saddr . tcp sport mod 2" },
  { name: "symhash", doc: "Symmetric hash (same result for both directions): `symhash mod N [offset N]`." },
  { name: "socket", doc: "Socket lookup expression: `socket transparent|mark|wildcard|cgroupv2 level N`." },
  { name: "osf", doc: "Passive OS fingerprinting: `osf [ttl loose|skip] name|version`." },
  { name: "exthdr", doc: "IPv6 extension header existence: `exthdr hbh exists`." },
  { name: "ipsec", doc: "IPsec expression: `ipsec in|out [spnum N] reqid|spi|ip saddr|...`." },
  { name: "rt", doc: "Routing data expression: `rt classid|nexthop|mtu|ipsec`." },
  { name: "tunnel", doc: "Tunnel metadata expression." },
];

export const LOG_OPTIONS: readonly Doc[] = [
  { name: "prefix", doc: "Log message prefix (string)." },
  { name: "level", doc: "Syslog level: emerg, alert, crit, err, warn, notice, info, debug, audit." },
  { name: "group", doc: "NFLOG group to send messages to." },
  { name: "snaplen", doc: "Length of packet payload to include in netlink message." },
  { name: "queue-threshold", doc: "Number of packets to queue in kernel before sending to userspace." },
  { name: "flags", doc: "Log flags: `tcp sequence,options`, `ip options`, `skuid`, `ether`, `all`." },
];
export const LOG_LEVELS = ["emerg", "alert", "crit", "err", "warn", "notice", "info", "debug", "audit"] as const;

export const REJECT_WITH: readonly Doc[] = [
  { name: "icmp", doc: "Reply with an ICMP (IPv4) error." },
  { name: "icmpv6", doc: "Reply with an ICMPv6 error." },
  { name: "icmpx", doc: "Reply with a family-independent ICMP error (inet/bridge/netdev)." },
  { name: "tcp", doc: "`with tcp reset`: reply with a TCP RST." },
];
export const REJECT_CODES: Record<string, readonly string[]> = {
  icmp: ["host-unreachable", "net-unreachable", "prot-unreachable", "port-unreachable", "net-prohibited", "host-prohibited", "admin-prohibited", "frag-needed"],
  icmpv6: ["no-route", "admin-prohibited", "addr-unreachable", "port-unreachable", "policy-fail", "reject-route"],
  icmpx: ["host-unreachable", "no-route", "port-unreachable", "admin-prohibited"],
  tcp: ["reset"],
};

export const NAT_FLAGS: readonly Doc[] = [
  { name: "persistent", doc: "Give a client the same source/destination address for each connection." },
  { name: "random", doc: "Randomize source port mapping." },
  { name: "fully-random", doc: "Fully randomize source port mapping (PRNG)." },
];

export const RATE_UNITS = ["second", "minute", "hour", "day", "week"] as const;
export const BYTE_UNITS = ["bytes", "kbytes", "mbytes", "gbytes"] as const;

/** Words that, at the start of a statement position, are valid without further knowledge. */
export const OTHER_STATEMENT_WORDS: ReadonlySet<string> = new Set([
  "counter", "log", "limit", "snat", "dnat", "masquerade", "redirect", "tproxy", "notrack", "dup", "fwd",
  "quota", "comment", "add", "update", "delete", "set", "flow", "synproxy", "meter", "last", "xt",
  "meta", "ct", "fib", "numgen", "jhash", "symhash", "socket", "osf", "exthdr", "ipsec", "tunnel",
  "vlan", "ether", "arp", "ip", "ip6", "tcp", "udp", "udplite", "sctp", "dccp", "th", "ah", "esp", "comp",
  "icmp", "icmpv6", "igmp", "gre", "hbh", "frag", "rt", "dst", "mh", "srh",
]);

export function docFor(list: readonly Doc[], name: string): Doc | undefined {
  return list.find((d) => d.name === name);
}

export function allFieldNames(proto: string): string[] {
  return PROTOCOL_MAP.get(proto)?.fields.map((f) => f.name) ?? [];
}
