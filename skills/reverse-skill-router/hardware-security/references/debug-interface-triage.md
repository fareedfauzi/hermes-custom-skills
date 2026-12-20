# Debug Interface Triage

1. Find the silkscreen labels: TX RX GND VCC TDI TDO TCK TMS  
2. Match the voltage before connecting  
3. Start with read-only serial logs  
4. Record the U-Boot interrupt key and environment variables (do not run saveenv casually)  
5. SHA256 the image after extraction  
