# Lab architecture and setup

I used separate Windows and web sessions to stay within the memory available on a 16 GB Mac. The Wazuh dashboard runs on SOC01. I access it through a local port forward on the Mac.

```mermaid
flowchart TD
    M["Mac · UTM"] -->|"Local SSH and HTTPS forwards"| S["SOC01 · Wazuh manager"]
    W["WEB01 · Ubuntu"] -->|"Agent · TCP 1517"| S
    P["WIN01 · Windows 11"] -->|"Agent · TCP 1517"| S
    K["KALI01 · Test client"] -.->|"HTTP exercise · TCP 8080"| W
```

| Machine | Lab address | Role |
| --- | --- | --- |
| SOC01 | `10.77.0.10` | Wazuh manager, indexer and dashboard |
| WEB01 | `10.77.0.20` | Ubuntu agent and training application |
| WIN01 | `10.77.0.30` | Windows agent for PowerShell and file monitoring |
| KALI01 | `10.77.0.40` | Client for controlled requests to WEB01 |

## Setup evidence

| Evidence | What I checked |
| --- | --- |
| [UTM inventory and recovery point](images/01-utm-clean-lab.webp) | UTM lists all four VMs. The snapshot pane shows the saved SOC01 disk state. |
| [Manager firewall and forwarding](images/02-soc01-firewall.webp) | UFW allows agent traffic on TCP 1517 from the two endpoint addresses. IPv4 and IPv6 forwarding both report zero. |
| [Ubuntu agent connection](images/03-web01-agent.webp) | WEB01 received four ping replies from SOC01 and its Wazuh agent reported `connected`. |
| [Test client routing](images/04-kali01-routes.webp) | KALI01 has the expected lab address. Both default-route queries returned no entries. |

## Troubleshooting a disconnected endpoint

After I removed WEB01’s temporary network adapter, the remaining interface appeared as `enp0s1`. Netplan still assigned the lab address to `enp0s2`. The interface was up, but WEB01 had no lab IPv4 address.

I checked the interface identity, corrected the Netplan mapping and verified the local route for `10.77.0.0/24`. I tested connectivity to `10.77.0.10` and checked the Wazuh agent state separately. The first check established network reachability. The second confirmed the agent had reconnected.

## Detection path

The training service writes one JSON record per event on WEB01. The Wazuh agent collects it, the lab decoders map its fields, and the scheduled detector evaluates the lab rule. The Windows agent monitors the disposable ledger. I checked the PowerShell marker in Windows Event Viewer and the file changes in Wazuh.

The addresses refer to the private LAB network. I tested the web and Windows endpoints in separate sessions. The application restriction exercised on WEB01 covers requests to the training server only.

[Detection configuration](../lab/README.md) · [Return to the investigation](../README.md)
