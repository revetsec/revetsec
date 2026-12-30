/*
 * Copyright 2026 Revetware LLC.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package example.stores;

import java.io.PrintWriter;
import java.util.List;
import org.junit.platform.launcher.Launcher;
import org.junit.platform.launcher.LauncherDiscoveryRequest;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;
import org.junit.platform.launcher.listeners.SummaryGeneratingListener;
import org.junit.platform.launcher.listeners.TestExecutionSummary;

import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;

/** Runs each downstream store's inherited Jupiter tests on the module path. */
public final class ModuleConsumer {
    public static void main(String[] args) {
        Launcher launcher = LauncherFactory.create();
        PrintWriter output = new PrintWriter(System.out, true);
        for (Class<?> suite : List.of(RefreshTests.class, FileRefreshTests.class, ReplayTests.class, FileReplayTests.class, IssuerStoreTests.class, TotpStoreTests.class, PasskeyStoreTests.class, PendingLoginStoreTests.class)) {
            LauncherDiscoveryRequest request = LauncherDiscoveryRequestBuilder.request().selectors(selectClass(suite)).build();
            SummaryGeneratingListener listener = new SummaryGeneratingListener();
            launcher.execute(request, listener);
            TestExecutionSummary summary = listener.getSummary();
            output.println(suite.getName());
            summary.printTo(output);
            summary.printFailuresTo(output);
            if (summary.getTestsFoundCount() == 0 || summary.getTotalFailureCount() > 0
                    || summary.getTestsSucceededCount() != summary.getTestsFoundCount()) {
                throw new AssertionError("Incomplete or failed store contracts in " + suite.getName());
            }
        }
    }
}
