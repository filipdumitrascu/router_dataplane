# router_dataplane

The dataplane of an IPv4 router in C: it receives Ethernet frames on several interfaces, decides
where each packet goes with a **longest prefix match**, resolves next-hop MAC addresses with
**ARP**, and answers with **ICMP** when something goes wrong.

> The interface I/O, list and queue helpers were provided as starter code; the forwarding logic
> (`router.c`) and the routing trie (`lib/trie.c`) are my implementation.

## Forwarding an IPv4 packet

1. If the packet is addressed to the router itself, answer with an ICMP **echo reply**.
2. Verify the **IPv4 checksum** and drop corrupted packets.
3. If the **TTL** would drop to zero, send ICMP **time exceeded** back to the sender; otherwise
   decrement it.
4. Find the best route with a **longest prefix match**; if there is none, send ICMP
   **destination unreachable**.
5. Recompute the checksum, rewrite the source and destination **MAC addresses** and send the frame
   on the route's interface.

## Longest prefix match on a trie

A linear scan of a large routing table is slow, so the routes are stored in a **binary trie**:
each level is one bit of the prefix, and a prefix of length *n* (the number of 1 bits in its mask)
is inserted *n* levels deep. Finding the route for a destination walks down the trie along the
bits of its IP address and keeps the last node that ends a prefix, so a lookup takes at most 32
steps, whatever the size of the table.

## ARP

When the MAC address of the next hop is not known yet:

- the packet is put **on hold** in a queue and an **ARP request** is broadcast;
- when the **ARP reply** arrives, its address is stored in an **ARP cache**, and every packet
  waiting for that next hop is sent;
- later packets to the same next hop use the cache directly, with no new request.

The router also answers ARP requests for its own interfaces.

## Build

```bash
make
```

The router runs inside a Mininet topology (not included), with a routing table file given as argument.
