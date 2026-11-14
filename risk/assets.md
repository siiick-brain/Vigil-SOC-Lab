# Asset inventory

This inventory documents critical digital assets for the lab environment and the fictional small organization (ExampleCorp).

## Lab infrastructure assets

| Asset ID | Asset name | Component / Role | IP / Hostname | Classification | Owner |
|---|---|---|---|---|---|
| LAB-01 | Wazuh Manager | Central SIEM engine and analysisd daemon | 172.31.0.10 | Confidential | SecOps Lead |
| LAB-02 | Wazuh Indexer | OpenSearch data store for security events | 172.31.0.11 | Confidential | SecOps Lead |
| LAB-03 | Wazuh Dashboard | Web UI interface for visualization and alerts | 172.31.0.12 | Internal | SecOps Lead |
| LAB-04 | web01 | Ubuntu Linux endpoint running web application | 172.30.0.20 | Internal | Systems Admin |
| LAB-05 | db01 | Rocky Linux endpoint running relational database | 172.30.0.21 | Confidential | Database Admin |
| LAB-06 | Firewall | Linux iptables packet filtering container | 172.30.0.30 | Restricted | Network Admin |
| LAB-07 | Central App | Internal JSON telemetry and API service | 172.30.0.22 | Internal | Application Lead |

## ExampleCorp enterprise assets (fictional context)

| Asset ID | Asset name | Description | Criticality | Data handled | Owner |
|---|---|---|---|---|---|
| ENT-01 | Corporate Workstations | Employee laptops running Windows and Linux | High | Internal communications, source code | IT Operations |
| ENT-02 | Identity Provider | Single sign-on and directory service | Critical | Credentials, user profiles | Security Team |
| ENT-03 | Email Infrastructure | Local training mail server (Mailpit) | Medium | Training communications | IT Operations |
| ENT-04 | Customer Web Portal | External web service (Juice Shop lab target) | High | Customer accounts, product catalog | Engineering Lead |
| ENT-05 | VPN Gateway | WireGuard remote access gateway | Critical | Encrypted network tunnels | Network Admin |
