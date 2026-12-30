# Hands-on tauEDGE

[简体中文](README.zh-CN.md)  ·  [Documentation](../README.md)

A warehouse needs a page where staff can check whether an order has shipped. The page is just a file. The answer changes whenever someone packs a box. How can one web address serve both?

[Open the order lookup lab →](01-site.md)

You can follow the requests on paper or run them on one machine. To try it, [prepare a gateway](build.md) and Python 3.10+. The first two lessons use a browser and curl. All examples listen on loopback.

## Choose the decision you need to make

| What changed? | What to try |
|---|---|
| The page loads but the lookup fails. | [01 · Follow a click](01-site.md). Start the backend and compare a missing order with an unreachable service. |
| The site needs HTTPS. The API still speaks HTTP. | [02 · Decide where TLS ends](02-api.md). Follow the same order number through a second connection. |
| A scanner sends UDP. The application owns the protocol. | [03 · Choose the right listener](03-forwarding.md). See why the gateway stops serving HTML. |
| A new server is taking over. | [04 · Verify a rollout](04-cluster.md). Check both a receipt and a live connection. |

Only need to serve a website? Stop after lesson 2. The other two labs are independent.

---

[Why does the page load but the order lookup fail?](01-site.md) →
