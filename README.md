# NextDNS Network Diagnostic

Usage Instructions: [nextdns.io/diag](https://nextdns.io/diag)

Traceroutes have a two-minute overall timeout per destination and a five-second
timeout per probe, covering both sending and receiving. If a trace times out,
the diagnostic reports the hops collected so far along with the timeout error.

## ECS latency tests

For Google, Facebook, CDN77 and Azure Front Door, the diagnostic queries the
same authoritative server three times. It omits ECS for the baseline, sends the
client’s public IPv4 /24 or IPv6 /56 for the second query, and sends the prefix
reported by NextDNS for the third. It sends one ICMP echo to the first A or AAAA
address in each reply. IPv6 tests run when IPv6 connectivity is available.

The diagnostic resolves `test.nextdns.io` through the OS so a system DoH
profile can handle the lookup. The tester's `ecsPrefix` field gives the
anonymized prefix for the DNS client when its NextDNS configuration enables
ECS and a mapping exists. For the CDN comparison, diag requests
`?ecsSource=srcIP` over IPv4 and IPv6 to get the mapping for each HTTPS source
address under that configuration. The tester handles its own DNS name locally.
The CDN queries measure how each authority responds to the reported prefix.

If the tester omits the prefix, diag still runs the no-ECS and client-prefix
measurements. This also works with older tester responses.

Each result includes the DNS server, destination address, ICMP round-trip time
or error, and any ECS scope acknowledged by the authority. A scope of zero means
the answer is valid for all prefixes. The no-ECS baseline reflects the
authority’s answer to a direct query from the machine running the diagnostic.
