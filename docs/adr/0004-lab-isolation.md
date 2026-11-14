# ADR 0004: Keep simulations on an internal network

## Status

Accepted

## Context

Attack simulation is safe only when its targets are under the lab owner's control.

## Decision

Use an internal Docker network with an explicit subnet for endpoints, the application and simulations. Every simulator must verify that the resolved target belongs to that subnet and refuse any other target. Attach only the manager, indexer and dashboard to a separate bridge with IP masquerading disabled so their published ports can bind to localhost. Do not attach endpoints or simulators to that bridge.

## Consequences

Simulations can reach lab containers without using public targets. Host access to the dashboard and services is limited to loopback port bindings. The subnets must be checked for host conflicts before the stack starts. No simulation may capture real network traffic.
