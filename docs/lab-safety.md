# Lab safety

This project is an isolated defensive lab. The current `simulate/run_all.py`
replays fixed log samples through the local Wazuh logtest API and does not
contact endpoints or generate network traffic. It does not perform login
attempts, change endpoint files or create accounts.

Any future network simulation must resolve its target to the dedicated Docker
network `172.30.0.0/24` and refuse targets outside that subnet.

Services publish ports on `127.0.0.1` only. Do not connect real endpoints,
capture real network traffic or run scans against public or private hosts
outside the lab network.

Training content uses the fictional ExampleCorp. Email stays in the local Mailpit service. No real people, addresses or brands are used. Training pages do not collect input.

Use generated credentials stored only in the ignored `.env` file. Do not commit credentials, private keys or real logs. The lab is for learning and validation only. It is not a production SOC.
