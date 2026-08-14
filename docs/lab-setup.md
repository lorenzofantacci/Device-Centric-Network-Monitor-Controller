# Lab Setup

## Network

The project currently runs across two Ubuntu VMs: a gateway and a client.

The gateway is between an external VMware NAT network and a separate private network used by client.

Current setup:

    Internet
        |
    VMware NAT
        |
    Gateway
      enp2s0   - external (DHCP)
      enp26s0  - 10.0.10.1/24
        |
    Private network
        |
    Client A
      enp26s0  - 10.0.10.11/24
      gateway  - 10.0.10.1

The networks are separated so the client does not communicate externally on its own connection. 
Its traffic is instead sent through the gateway where it will be monitored and controlled.

## Gateway

The gateway has two interfaces.

`enp2s0` connects to VMware's NAT network, currently gets its address through DHCP.

`enp26s0` is connected to the private network and is statically configured as:

    10.0.10.1/24

The gateway currently has Internet access.

## Client A

Client A is only connected to the private network, statically configured as:

    10.0.10.11/24

with:

    default via 10.0.10.1

The client's route for traffic outside the local network.

## Current state

Client A can now reach both the gateway and external addresses:

    ping 10.0.10.1
    ping 1.1.1.1

IPv4 forwarding is enabled on the gateway and nftables is used to
masquerade traffic from 10.0.10.0/24 as it leaves through enp2s0.

Both persist across reboots.

Traffic now follows:

    Client A (10.0.10.11)
        |
    Gateway (10.0.10.1)
        |
    forwarding + NAT
        |
    enp2s0
        |
    VMware NAT
        |
    Internet
