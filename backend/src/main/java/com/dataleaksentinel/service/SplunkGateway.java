package com.dataleaksentinel.service;

public interface SplunkGateway {

    String getServerInfo() throws Exception;

    String searchSecurityEvents(int limit) throws Exception;

    String searchNetworkConnections(int limit) throws Exception;
}
