package com.acme.billing;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public final class App {
    private static final Logger LOG = LogManager.getLogger(App.class);

    private App() {}

    /** Logs a request header verbatim: with log4j-core 2.14.1 a "${jndi:ldap://...}" value triggers a JNDI lookup (CVE-2021-44228). */
    public static void handle(String userAgent, String invoiceId) {
        LOG.info("Invoice {} requested by {}", invoiceId, userAgent);
    }

    public static void main(String[] args) {
        handle(args.length > 0 ? args[0] : "curl/8.4.0", "inv_42");
    }
}
