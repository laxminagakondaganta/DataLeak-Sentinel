
package com.dataleaksentinel.service;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Service
public class SplunkEventParser {

    private final ObjectMapper objectMapper;

    public SplunkEventParser(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public List<ParsedWindowsEvent> parseEvents(String ndjson)
            throws Exception {

        List<ParsedWindowsEvent> events = new ArrayList<>();

        for (String line : ndjson.split("\\R")) {

            if (line.isBlank()) {
                continue;
            }

            JsonNode root = objectMapper.readTree(line);
            JsonNode result = root.path("result");

            if (result.isMissingNode() || !result.has("_raw")) {
                continue;
            }

            String rawXml = result.path("_raw").asText();

            if (rawXml.isBlank()) {
                continue;
            }

            events.add(parseWindowsXml(
                    rawXml,
                    result.path("host").asText(),
                    result.path("source").asText()
            ));
        }

        return events;
    }

    private ParsedWindowsEvent parseWindowsXml(
            String rawXml,
            String hostname,
            String eventSource
    ) throws Exception {

        DocumentBuilderFactory factory =
                DocumentBuilderFactory.newInstance();

        factory.setNamespaceAware(true);

        // Secure XML parser configuration
        factory.setFeature(
                XMLConstants.FEATURE_SECURE_PROCESSING, true);

        factory.setFeature(
                "http://apache.org/xml/features/disallow-doctype-decl",
                true);

        factory.setFeature(
                "http://xml.org/sax/features/external-general-entities",
                false);

        factory.setFeature(
                "http://xml.org/sax/features/external-parameter-entities",
                false);

        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);

        Document document = factory.newDocumentBuilder().parse(
                new ByteArrayInputStream(
                        rawXml.getBytes(StandardCharsets.UTF_8)
                )
        );

        String username = getDataValue(
                document, "SubjectUserName");

        String objectName = getDataValue(
                document, "ObjectName");

        String processName = getDataValue(
                document, "ProcessName");

        String accessMask = getDataValue(
                document, "AccessMask");

        String eventId = getElementValue(
                document, "EventID");

        String eventRecordId = getElementValue(
                document, "EventRecordID");

        String systemTime = getAttributeValue(
                document, "TimeCreated", "SystemTime");

        Instant timestamp = Instant.parse(systemTime);

        String accessType = "0x1".equalsIgnoreCase(accessMask)
                ? "ReadData"
                : "Other";

        return new ParsedWindowsEvent(
                username,
                hostname,
                eventId,
                eventRecordId,
                objectName,
                processName,
                accessMask,
                accessType,
                timestamp,
                eventSource,
                rawXml
        );
    }

    private String getDataValue(Document document, String name) {

        NodeList nodes =
                document.getElementsByTagNameNS("*", "Data");

        for (int i = 0; i < nodes.getLength(); i++) {

            Element element = (Element) nodes.item(i);

            if (name.equals(element.getAttribute("Name"))) {
                return element.getTextContent();
            }
        }

        return null;
    }

    private String getElementValue(
            Document document,
            String elementName
    ) {

        NodeList nodes =
                document.getElementsByTagNameNS("*", elementName);

        if (nodes.getLength() == 0) {
            return null;
        }

        return nodes.item(0).getTextContent();
    }

    private String getAttributeValue(
            Document document,
            String elementName,
            String attributeName
    ) {

        NodeList nodes =
                document.getElementsByTagNameNS("*", elementName);

        if (nodes.getLength() == 0) {
            return null;
        }

        Element element = (Element) nodes.item(0);

        return element.getAttribute(attributeName);
    }
}
