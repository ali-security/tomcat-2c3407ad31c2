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
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * The CGI scripts used by these tests are "executed" with cat so that no
 * script interpreter is required. cat writes the script content, which is a
 * valid CGI response, to stdout.
 */
public class TestCGIServlet extends TomcatBaseTest {

    private static final String CGI_SCRIPT_CONTENT = "Content-Type: text/plain\r\n\r\nCGI-OK";

    // JrePlatform is not available in this version
    private static final boolean IS_WINDOWS = File.separatorChar == '\\';


    @Test
    public void testScriptFound() throws Exception {
        Assume.assumeFalse(IS_WINDOWS);

        File appDir = createApp();
        File script = new File(appDir, "WEB-INF/cgi/test.cgi");
        writeScript(script);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, "/cgi-bin/test.cgi", res);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertEquals("CGI-OK", res.toString());
    }


    /*
     * The CGI script must only be found if the case of the request matches the
     * case of the script. On case insensitive file systems, a case variant must
     * not be used to bypass security constraints configured for the script.
     */
    @Test
    public void testScriptCaseVariantNotFound() throws Exception {
        File appDir = createApp();
        File script = new File(appDir, "WEB-INF/cgi/test.cgi");
        writeScript(script);

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, "/cgi-bin/TEST.CGI", res);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
    }


    /*
     * The CGI script must be located via the web application's resources so
     * the resource checks (case sensitivity, canonical path and linking
     * restrictions) are applied. Since allowLinking is false by default, a
     * script that is a symbolic link must not be found.
     */
    @Test
    public void testScriptSymlinkNotFound() throws Exception {
        Assume.assumeFalse(IS_WINDOWS);

        File appDir = createApp();

        File outsideDir = new File(getTemporaryDirectory(), "cgi-outside");
        Assert.assertTrue(outsideDir.mkdirs() || outsideDir.isDirectory());
        addDeleteOnTearDown(outsideDir);
        File outsideScript = new File(outsideDir, "outside.cgi");
        writeScript(outsideScript);

        File link = new File(appDir, "WEB-INF/cgi/link.cgi");
        try {
            Files.createSymbolicLink(link.toPath(), outsideScript.toPath());
        } catch (IOException | UnsupportedOperationException e) {
            Assume.assumeNoException(e);
        }

        ByteChunk res = new ByteChunk();
        int rc = doRequest(appDir, "/cgi-bin/link.cgi", res);

        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
    }


    private File createApp() {
        File appDir = new File(getTemporaryDirectory(), "cgi-app");
        File cgiDir = new File(appDir, "WEB-INF/cgi");
        Assert.assertTrue(cgiDir.mkdirs() || cgiDir.isDirectory());
        addDeleteOnTearDown(appDir);
        return appDir;
    }


    private void writeScript(File script) throws IOException {
        Files.write(script.toPath(), CGI_SCRIPT_CONTENT.getBytes(StandardCharsets.ISO_8859_1));
    }


    private int doRequest(File appDir, String uri, ByteChunk res) throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", appDir.getAbsolutePath());

        Wrapper w = Tomcat.addServlet(ctx, "cgi", new CGIServlet());
        w.addInitParameter("cgiPathPrefix", "WEB-INF/cgi");
        w.addInitParameter("executable", "cat");
        ctx.addServletMappingDecoded("/cgi-bin/*", "cgi");

        tomcat.start();

        return getUrl("http://localhost:" + getPort() + uri, res, null);
    }
}
