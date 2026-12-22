package com.dataleaksentinel.service;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
@Service
@Profile("private-cloud")
public class PrivateCloudSplunkService implements SplunkGateway {
    private IllegalStateException unavailable() {
        return new IllegalStateException(
                "Live Splunk integration is unavailable in the "
                + "Private Cloud Showcase. Historical telemetry "
                + "is available from the cloud database."
        );
    }
    @Override
    public String getServerInfo() {
        return """
                {
                  "connected": false,
                  "mode": "PRIVATE_CLOUD_SHOWCASE",
                  "provider": "DataLeak Sentinel",
                  "message": "Live Splunk is not connected. "
                    + "Historical telemetry is stored in the cloud database."
                }
                """;
    }
    @Override
    public String searchSecurityEvents(int limit) {
        throw unavailable();
    }
    @Override
    public String searchNetworkConnections(int limit) {
        throw unavailable();
    }
}
