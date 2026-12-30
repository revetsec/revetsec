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

import com.revetsec.conformance.store.DpopControlledReplayCacheConformanceTests;
import com.revetsec.oauth.DpopReplayCache;
import com.revetsec.oauth.DpopReplayCache.MarkResult;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

/** Test-only single writer. The restart case starts the reader only after the writer exits. */
public final class FileReplayTests extends DpopControlledReplayCacheConformanceTests {
    private static final String SYNTHETIC = "A".repeat(43);
    @TempDir Path directory;
    private int limit;
    private long nanos;
    private boolean fail, lose;

    @Override protected @NonNull DpopReplayCache newCache(@NonNull Integer capacity) {
        this.limit = capacity;
        return this::mark;
    }

    @Override protected @NonNull DpopReplayCache secondView(@NonNull DpopReplayCache first) {
        return this::mark;
    }

    @Override protected void advanceBackendTime(@NonNull Duration by) { this.nanos += by.toNanos(); }
    @Override protected void failNextMark() { this.fail = true; }
    @Override protected void loseNextMarkAcknowledgement() { this.lose = true; }

    private synchronized @NonNull MarkResult mark(@NonNull String key, @NonNull Duration retention, @NonNull Duration remaining) {
        if (this.fail) {
            this.fail = false;
            return MarkResult.UNAVAILABLE;
        }
        Path data = this.directory.resolve("marks");
        try {
            var entries = new Properties();
            if (Files.exists(data)) {
                try (var in = Files.newInputStream(data)) { entries.load(in); }
            }
            entries.values().removeIf(end -> Long.parseLong((String) end) <= this.nanos);
            if (entries.containsKey(key)) return MarkResult.ALREADY_PRESENT;
            if (entries.size() >= this.limit) return MarkResult.CAPACITY_REFUSED;
            entries.setProperty(key, Long.toString(Math.addExact(this.nanos, retention.toNanos())));
            var pending = Files.createTempFile(this.directory, "next", ".tmp");
            try (var out = Files.newOutputStream(pending, StandardOpenOption.WRITE, StandardOpenOption.SYNC)) {
                entries.store(out, null);
            }
            Files.move(pending, data, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            if (this.lose) {
                this.lose = false;
                return MarkResult.INDETERMINATE;
            }
            return MarkResult.MARKED;
        } catch (IOException failure) {
            return MarkResult.INDETERMINATE;
        }
    }

    @Test void retainsLiveMarkAfterWriterExit() throws Exception {
        var command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString()));
        var type = FileReplayTests.class;
        if (type.getModule().isNamed()) {
            command.addAll(List.of("--module-path", System.getProperty("jdk.module.path"),
                    "-m", type.getModule().getName() + "/" + type.getName()));
        } else {
            command.addAll(List.of("-cp", System.getProperty("java.class.path"), type.getName()));
        }
        command.add(this.directory.toString());
        var writer = new ProcessBuilder(command).inheritIO().start();
        try {
            assertTrue(writer.waitFor(20, TimeUnit.SECONDS));
            assertEquals(0, writer.exitValue());
        } finally {
            writer.destroyForcibly();
        }
        var afterRestart = newCache(1);
        advanceBackendTime(Duration.ofSeconds(180));
        assertEquals(MarkResult.ALREADY_PRESENT,
                afterRestart.markIfAbsent(SYNTHETIC, Duration.ofMinutes(1), Duration.ofSeconds(2)));
    }

    public static void main(@NonNull String @NonNull [] args) {
        var writer = new FileReplayTests();
        writer.directory = Path.of(args[0]);
        var result = writer.newCache(1).markIfAbsent(SYNTHETIC, Duration.ofSeconds(180).plusNanos(1), Duration.ofSeconds(2));
        if (result != MarkResult.MARKED) throw new AssertionError("No durable receipt");
    }
}
