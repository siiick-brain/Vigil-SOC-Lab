# ADR 0004: Keep simulations on an internal network

## Status

Accepted

## Context

Attack simulation is safe only when its targets are under the lab owner's control.

## Decision

Use an internal Docker network with an explicit subnet for endpoints, the application and simulations. Every simulator must verify that the resolved target belongs to that subnet and refuse any other target. Attach only the manager, indexer and dashboard to a separate bridge with IP masquerading disabled so their published ports can bind to localhost. Do not attach endpoints or simulators to that bridge.

## Consequences

Simulations can reach lab containers without using public targets. Host access to the dashboard and services is limited to loopback port bindings. The subnets must be checked for host conflicts before the stack starts. No simulation may capture real network traffic.

## Amendment (2026-11-16, item 18)

The deliberately vulnerable Juice Shop runs on a third internal network, `vigil-soc-web`
(`172.30.1.0/24`), shared only with nginx, so its server-side request forgery challenges cannot
reach the manager, indexer or endpoints. nginx also joins the host-access bridge to publish
`127.0.0.1:8080`. `web-lab/check_isolation.py` probes the boundary with a control from the lab
network; the result is in `artifacts/web/isolation-check.txt`.
