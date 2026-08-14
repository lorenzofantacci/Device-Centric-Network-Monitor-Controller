# Device-Centric Network Monitor & Controller  

A network activity monitoring application that extracts useful, device-specific network information and provides direct controls over traffic.

## Motivation  

I wanted to understand at a fundamental level what information could be extracted from a device's network activity, and how the mechanisms behind network monitoring and control work.

The project started from the idea of separating the traffic of multiple devices on a network and then turning raw packet data into useful, structured information about what each device is doing on the network.

The aim is to build a single application where that activity can be monitored, inspected and controlled.

## Initial Architecture

For the initial setup, the client VMs will connect to the internet through a Linux gateway VM. 
The monitor will run on the gateway so that traffic from each client passes through the machine running it.

         Internet
             |
       Linux Gateway VM
           /     \
     Client A   Client B
