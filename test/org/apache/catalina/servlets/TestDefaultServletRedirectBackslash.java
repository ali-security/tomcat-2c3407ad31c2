/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.servlets;

import java.io.File;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.coyote.ajp.Constants;
import org.apache.coyote.ajp.SimpleAjpClient;
import org.apache.coyote.ajp.TesterAjpMessage;

public class TestDefaultServletRedirectBackslash extends TomcatBaseTest {

    /*
     * Needs to be set before CoyoteAdapter is loaded so it applies to the entire test class.
     */
    @BeforeClass
    public static void allowBackslash() {
        System.setProperty("org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH", "true");
    }


    @Test
    public void testRedirectBackslashNotProtocolRelative() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        /*
         * The HTTP/1.1 request line parser always rejects a raw backslash in
         * this version (there is no relaxedPathChars option) so the request is
         * sent over AJP, which passes the request URI from the proxy through
         * unchanged.
         */
        Connector ajpConnector = new Connector("org.apache.coyote.ajp.AjpNioProtocol");
        ajpConnector.setPort(0);
        tomcat.getService().addConnector(ajpConnector);

        addDefaultServlet(tomcat);

        tomcat.start();

        SimpleAjpClient ajpClient = new SimpleAjpClient();
        ajpClient.setPort(ajpConnector.getLocalPort());
        ajpClient.setProtocol("HTTP/1.1");
        ajpClient.setUri("//\\jsp");
        ajpClient.connect();

        TesterAjpMessage forwardMessage = ajpClient.createForwardMessage();
        forwardMessage.end();

        TesterAjpMessage responseHeaders = ajpClient.sendMessage(forwardMessage);
        ajpClient.disconnect();

        Assert.assertEquals("/jsp/", getAjpRedirectLocation(responseHeaders));
    }


    @Test
    public void testRedirectDoubleSlashNotProtocolRelative() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        addDefaultServlet(tomcat);

        tomcat.start();

        RedirectClient client = new RedirectClient(getPort());
        String request = "GET //attacker.example/../jsp HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost:" + getPort() + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF + SimpleHttpClient.CRLF;
        client.setRequest(new String[] { request });
        client.connect();
        client.processRequest(false);

        Assert.assertEquals("302", client.getResponseLine().split(" ")[1]);
        Assert.assertTrue(client.getResponseHeaders().toString(),
                client.getResponseHeaders().contains("Location: /attacker.example/../jsp/"));
    }


    private static void addDefaultServlet(Tomcat tomcat) {
        File appDir = new File("test/webapp");
        Context ctx = tomcat.addContext("", appDir.getAbsolutePath());
        Wrapper defaultServlet = Tomcat.addServlet(ctx, "default", new DefaultServlet());
        defaultServlet.addMapping("/");
    }


    /*
     * Reads an AJP SEND_HEADERS message, checks that it is a 302 and returns
     * the value of the Location header.
     */
    private static String getAjpRedirectLocation(TesterAjpMessage message) {
        Assert.assertTrue(message.processHeader(false) > 0);

        // Should be a header message
        Assert.assertEquals(0x04, message.readByte());

        // Check status
        Assert.assertEquals(302, message.readInt());

        // Reason phrase
        message.readString();

        String location = null;
        int headerCount = message.readInt();
        for (int i = 0; i < headerCount; i++) {
            String name;
            byte b = message.readByte();
            if ((b & 0xFF) == 0xA0) {
                // Coded header (0xA001 is the first entry)
                name = Constants.getResponseHeaderForCode((message.readByte() & 0xFF) - 1);
            } else {
                int len = (b & 0xFF) << 8;
                len += message.readByte() & 0xFF;
                name = message.readString(len);
            }
            String value = message.readString();
            if ("Location".equalsIgnoreCase(name)) {
                location = value;
            }
        }

        Assert.assertNotNull("No Location header", location);
        return location;
    }


    private static class RedirectClient extends SimpleHttpClient {

        RedirectClient(int port) {
            setPort(port);
        }

        @Override
        public boolean isResponseBodyOK() {
            return true;
        }
    }
}
