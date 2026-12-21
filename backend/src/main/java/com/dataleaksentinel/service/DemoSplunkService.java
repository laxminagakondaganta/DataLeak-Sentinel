package com.dataleaksentinel.service;

import tools.jackson.databind.ObjectMapper;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

@Service
@Profile("demo")
public class DemoSplunkService implements SplunkGateway {

    private final ObjectMapper objectMapper;

    public DemoSplunkService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public String getServerInfo() {
        return """
                {
                  "demo": true,
                  "provider": "DataLeak Sentinel Demo Telemetry",
                  "mode": "SIMULATED",
                  "connection": "LOCAL DEMO DATA",
                  "message": "No live Splunk server is connected."
                }
                """;
    }

    @Override
    public String searchSecurityEvents(int limit) throws Exception {
        validateLimit(limit);

        String[] files = {
            "C:\\SensitiveData\\Employees.xlsx",
            "C:\\SensitiveData\\Payroll.xlsx",
            "C:\\SensitiveData\\CustomerRecords.csv",
            "C:\\SensitiveData\\FinancialReport.pdf",
            "C:\\SensitiveData\\ConfidentialPlan.docx"
        };
        StringBuilder response = new StringBuilder();

        for (int i = 0; i < Math.min(limit, files.length); i++) {
            Instant timestamp = Instant.now().minusSeconds(i * 90L);

            String rawXml = """
                    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                      <System>
                        <Provider Name="Microsoft-Windows-Security-Auditing"/>
                        <EventID>4663</EventID>
                        <EventRecordID>%d</EventRecordID>
                        <TimeCreated SystemTime="%s"/>
                        <Computer>DEMO-WIN11-01</Computer>
                      </System>
                      <EventData>
                        <Data Name="SubjectUserName">demo.analyst</Data>
                        <Data Name="ObjectName">%s</Data>
                        <Data Name="ProcessName">C:\\Windows\\explorer.exe</Data>
                        <Data Name="AccessMask">0x1</Data>
                      </EventData>
                    </Event>
                    """.formatted(
                    90001 + i,
                    timestamp,
                    files[i]
            );

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("_raw", rawXml);
            result.put("host", "DEMO-WIN11-01");
            result.put("source", "WinEventLog:Security");

            Map<String, Object> record = new LinkedHashMap<>();
            record.put("result", result);

            response.append(objectMapper.writeValueAsString(record))
                    .append('\n');
        }

        return response.toString();
    }

    @Override
    public String searchNetworkConnections(int limit) throws Exception {
        validateLimit(limit);

        StringBuilder response = new StringBuilder();

        for (int i = 0; i < limit; i++) {
            Map<String, Object> result = new LinkedHashMap<>();

            result.put("_time", Instant.now().minusSeconds(i * 30L).toString());
            result.put("uid", "DEMO-ZEEK-" + (10001 + i));
            result.put("orig_h", "10.10.20.15");
            result.put("orig_p", String.valueOf(51000 + i));
            result.put("resp_h", "203.0.113." + ((i % 20) + 1));
            result.put("resp_p", i % 2 == 0 ? "443" : "80");
            result.put("proto", "tcp");
            result.put("service", i % 2 == 0 ? "ssl" : "http");
            result.put("duration", "2.5");
            result.put("orig_bytes", i == 0 ? "12582912" : "2048");
            result.put("resp_bytes", "4096");
            result.put("conn_state", "SF");

            Map<String, Object> record = new LinkedHashMap<>();
            record.put("result", result);

            response.append(objectMapper.writeValueAsString(record))
                    .append('\n');
        }

        return response.toString();
    }

    private void validateLimit(int limit) {
        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException(
                    "Limit must be between 1 and 500"
            );
        }
    }
}
