# OT Security Assessment Safety Checklist

1. Authorization scope and emergency contact  
2. Whether active probing / write operations are permitted (default: no)  
3. Maintenance window and rollback plan  
4. Traffic mirroring takes priority over port scanning  
5. On discovering a high-severity issue, immediately stop expanding and report  
6. The report distinguishes: remotely exploitable vs. requires physical access  

Common protocol ports (for identification, not an exploitation manual): Modbus/TCP 502, S7comm 102, EtherNet/IP 44818, DNP3 20000.
