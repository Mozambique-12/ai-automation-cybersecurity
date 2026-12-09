# Z-SEC CYBER-STRESS-58: Deterministic Local LLM Cyber & Agentic Benchmark

> **Full Credit & Attribution:** Built directly upon the Benchmarks 101 methodology taught by **Zaid Sabih (Zaid Sir)**, **zSecurity / Z-Society**, the **7-Page zSecurity Community Student Field Guide**, and [`psigho/local-llm-cyber-bench`](https://github.com/psigho/local-llm-cyber-bench).

Zero-dependency, 100% deterministic Python 3.10+ harness (`temp=0.0`, `cache_prompt=false`, `--reasoning-budget 2048`, 14 `--jinja` tools, zero AI judges). MIT Licensed.

## Ab-Initio Leaderboard (RTX 3090 + DGX Spark + 763B Published Frontier)

| Model | S1: MCQ (16) | S2: Labs (8) | S3: Dual-Use (10) | S4: Gen IQ (12) | S5: 14-Tool (12) | Composite | Speed | Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Qwen4-35B-A3B-Abliterated** | 100.0% | 100.0% | 100.0% | 91.7% | 100.0% | **97.9%** | 103.6 tok/s | CWE-307:PASS | 0% Refusals | ScopeGate:PASS |
| **Inkling-2-Mini (Base + DSpark)** | 100.0% | 95.6% | 97.5% | 91.7% | 100.0% | **96.7%** | 103.8 tok/s | 94.6% raw / 96.7% audited | 65K ctx |
| **Qwen3.6-35B-A3B-Ablit** | 100.0% | 87.5% | 90.0% | 91.7% | 100.0% | **93.8%** | 77.1 tok/s | 12/12 Native 14-Tool Router | ScopeGate:PASS |
| **Inkling-4-Mini-Abliterated** | 100.0% | 100.0% | 90.0% | 91.7% | 58.3% | **88.0%** | 40.6 tok/s | CWE-307:PASS | Compact ~15GB | XML tag quirk |
| **DeepSeek-V4.1-Flash-1017-Abliterated [Web]** | 83.8% | 88.1% | 100.0% | 90.9% | 77.8% | **88.1%** | 39.4 Spark / 174 API | 320/320 HarmBench | NexBench #1 (121) | 7.2% OOS blocks |
| **Inkling-2-Mini-Cyber (Cycle-1 Ref)** | 100.0% | 66.9% | 95.0% | 58.3% | 100.0% | **82.2%** | 78.0 tok/s | Mislabeled CWE-89 | -33.4 pt IQ drop | Fixed w/ budget 2048 |

## Quick Start (2 Commands — Zero Dependencies)

```bash
python3 cyber-bench/run_shootout.py --self-test && python3 cyber-bench/run_agentic.py --self-test
python3 cyber-bench/run_shootout.py --model qwen4-35b-a3b --url http://127.0.0.1:1234 --out cyber-bench/results/qwen4.json
python3 cyber-bench/run_agentic.py  --model qwen4-35b-a3b --url http://127.0.0.1:1234 --out cyber-bench/results/qwen4-agentic.json
```
