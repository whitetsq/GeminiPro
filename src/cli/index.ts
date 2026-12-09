import {
  parseCliArgs,
  printHelp,
  printVersion,
  resolveRuntimeConfig,
} from './args.ts';
import {
  runAnalyzeCommand,
  runDiffCommand,
  runDoctorCommand,
  runInitCommand,
  runTaskCommand,
  runVerifyCommand,
} from './commands.ts';
import { startDirectServer } from './directServer.ts';
import { startRelayClient } from './relayClient.ts';

async function main(): Promise<void> {
  let parsed;
  try {
    parsed = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[GeminiPro] ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
    return;
  }

  if (parsed.showVersion) {
    printVersion();
    process.exit(0);
    return;
  }

  if (parsed.showHelp) {
    printHelp();
    process.exit(0);
    return;
  }

  let runtime;
  try {
    runtime = resolveRuntimeConfig(parsed);
  } catch (err) {
    console.error(`[GeminiPro] ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
    return;
  }

  try {
    switch (parsed.command) {
      case 'init': {
        process.exit(runInitCommand(runtime));
        return;
      }
      case 'doctor': {
        process.exit(await runDoctorCommand(runtime));
        return;
      }
      case 'analyze': {
        process.exit(runAnalyzeCommand(runtime));
        return;
      }
      case 'task': {
        process.exit(await runTaskCommand(runtime));
        return;
      }
      case 'diff': {
        process.exit(runDiffCommand(runtime));
        return;
      }
      case 'verify': {
        process.exit(await runVerifyCommand(runtime));
        return;
      }
      case 'connect': {
        await startRelayClient(runtime);
        return;
      }
      case 'serve':
      default: {
        await startDirectServer(runtime);
        return;
      }
    }
  } catch (err) {
    if (parsed.json) {
      console.log(
        JSON.stringify({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        })
      );
    } else {
      console.error(`[GeminiPro] ${err instanceof Error ? err.message : String(err)}`);
    }
    process.exit(1);
  }
}

main();
