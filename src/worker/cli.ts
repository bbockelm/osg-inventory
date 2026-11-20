import { loadEnv } from "@/lib/config";
import { log, startWorker } from "./main";

const worker = startWorker(loadEnv(process.env));
log("worker.start");

let stopping = false;
for (const sig of ["SIGTERM", "SIGINT"] as const) {
  process.on(sig, () => {
    if (stopping) return;
    stopping = true;
    log("worker.stop", { signal: sig });
    worker.stop().then(
      () => process.exit(0),
      () => process.exit(1),
    );
  });
}
