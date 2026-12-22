package com.dataleaksentinel.service;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Base64;

@Service
@Profile("!demo & !private-cloud")
public class SplunkService implements SplunkGateway {

    private final HttpClient httpClient;
    private final String splunkUrl;
    private final String username;
    private final String password;

    public SplunkService() throws Exception {

        this.splunkUrl = requireEnvironmentVariable("SPLUNK_URL");
        this.username = requireEnvironmentVariable("SPLUNK_USERNAME");
        this.password = requireEnvironmentVariable("SPLUNK_PASSWORD");

        String truststorePath =
                requireEnvironmentVariable("TRUSTSTORE_PATH");

        String truststorePassword =
                requireEnvironmentVariable("TRUSTSTORE_PASSWORD");

        KeyStore trustStore = KeyStore.getInstance("PKCS12");

        try (InputStream input = Files.newInputStream(
                Path.of(truststorePath))) {

            trustStore.load(
                    input,
                    truststorePassword.toCharArray()
            );
        }

        TrustManagerFactory trustManagerFactory =
                TrustManagerFactory.getInstance(
                        TrustManagerFactory.getDefaultAlgorithm()
                );

        trustManagerFactory.init(trustStore);

        SSLContext sslContext = SSLContext.getInstance("TLS");

        sslContext.init(
                null,
                trustManagerFactory.getTrustManagers(),
                null
        );

        this.httpClient = HttpClient.newBuilder()
                .sslContext(sslContext)
                .connectTimeout(Duration.ofSeconds(15))
                .build();
    }

    private String requireEnvironmentVariable(String name) {

        String value = System.getenv(name);

        if (value == null || value.isBlank()) {
            throw new IllegalStateException(
                    "Missing environment variable: " + name
            );
        }

        return value;
    }

    @Override
    public String getServerInfo() throws Exception {

        String endpoint =
                splunkUrl + "/services/server/info?output_mode=json";

        String credentials = username + ":" + password;

        String encodedCredentials = Base64.getEncoder()
                .encodeToString(
                        credentials.getBytes(StandardCharsets.UTF_8)
                );

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(endpoint))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Basic " + encodedCredentials)
                .header("Accept", "application/json")
                .GET()
                .build();

        HttpResponse<String> response = httpClient.send(
                request,
                HttpResponse.BodyHandlers.ofString()
        );

        if (response.statusCode() != 200) {
            throw new IllegalStateException(
                    "Splunk API returned HTTP " +
                            response.statusCode()
            );
        }

        return response.body();
    }

    @Override
    public String searchSecurityEvents(int limit) throws Exception {

        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException(
                    "Limit must be between 1 and 500"
            );
        }

        String splQuery =
                "search index=* EventCode=4663 | head " + limit;

        String encodedSearch =
                URLEncoder.encode(
                        splQuery,
                        StandardCharsets.UTF_8
                );

        String formData =
                "search=" + encodedSearch +
                        "&output_mode=json";

        String endpoint =
                splunkUrl + "/services/search/jobs/export";

        String credentials = username + ":" + password;

        String encodedCredentials = Base64.getEncoder()
                .encodeToString(
                        credentials.getBytes(StandardCharsets.UTF_8)
                );

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(endpoint))
                .timeout(Duration.ofSeconds(60))
                .header("Authorization", "Basic " + encodedCredentials)
                .header(
                        "Content-Type",
                        "application/x-www-form-urlencoded"
                )
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(formData))
                .build();

        HttpResponse<String> response = httpClient.send(
                request,
                HttpResponse.BodyHandlers.ofString()
        );

        if (response.statusCode() != 200) {
            throw new IllegalStateException(
                    "Splunk search failed with HTTP " +
                            response.statusCode()
            );
        }

        return response.body();
    }

    @Override
    public String searchNetworkConnections(int limit) throws Exception {

        if (limit < 1 || limit > 500) {
            throw new IllegalArgumentException(
                    "Limit must be between 1 and 500"
            );
        }

        String splQuery =
                "search index=* sourcetype=zeek:conn "
                        + "| rex field=_raw \"(?m)^(?<zeek_ts>\\\\d+(?:\\\\.\\\\d+)?)\\\\t(?<uid>[^\\\\t\\\\r\\\\n]+)\\\\t(?<orig_h>[^\\\\t\\\\r\\\\n]+)\\\\t(?<orig_p>[^\\\\t\\\\r\\\\n]+)\\\\t(?<resp_h>[^\\\\t\\\\r\\\\n]+)\\\\t(?<resp_p>[^\\\\t\\\\r\\\\n]+)\\\\t(?<proto>[^\\\\t\\\\r\\\\n]+)\\\\t(?<service>[^\\\\t\\\\r\\\\n]*)\\\\t(?<duration>[^\\\\t\\\\r\\\\n]*)\\\\t(?<orig_bytes>[^\\\\t\\\\r\\\\n]*)\\\\t(?<resp_bytes>[^\\\\t\\\\r\\\\n]*)\\\\t(?<conn_state>[^\\\\t\\\\r\\\\n]+)\" "
                        + "| where isnotnull(uid) "
                        + "| eval _time=tonumber(zeek_ts) "
                        + "| table _time uid orig_h orig_p resp_h resp_p proto service duration orig_bytes resp_bytes conn_state "
                        + "| head " + limit;

        String encodedSearch =
                URLEncoder.encode(
                        splQuery,
                        StandardCharsets.UTF_8
                );

        String formData =
                "search=" + encodedSearch +
                        "&output_mode=json";

        String endpoint =
                splunkUrl + "/services/search/jobs/export";

        String credentials = username + ":" + password;

        String encodedCredentials =
                Base64.getEncoder().encodeToString(
                        credentials.getBytes(StandardCharsets.UTF_8)
                );

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(endpoint))
                .timeout(Duration.ofSeconds(60))
                .header("Authorization", "Basic " + encodedCredentials)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(formData))
                .build();

        HttpResponse<String> response = httpClient.send(
                request,
                HttpResponse.BodyHandlers.ofString()
        );

        if (response.statusCode() != 200) {
            throw new IllegalStateException(
                    "Splunk network search failed with HTTP " +
                            response.statusCode()
            );
        }

        return response.body();
    }
}
