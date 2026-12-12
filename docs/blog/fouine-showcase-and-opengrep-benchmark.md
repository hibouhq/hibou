---
title: "Introducing Fouine: Cross-File Rust SAST, IaC & Secrets — and How It Compares to Opengrep"
status: draft
topics:
  - fouine
  - sast
  - benchmark
  - opengrep
---

> **Draft placeholder.** Sections below outline the upcoming Fouine showcase and benchmark against Opengrep.

## Why We Built Fouine

<!-- TODO: Motivation, external scanner limits, and unified standalone + Hibou architecture -->

## Architecture Overview (Two-Stage FlowIR + Merkle Cache)

<!-- TODO: Stage 1 per-file UnitFacts (ANF FlowIR + syntactic type facts) and Stage 2 in-memory SymbolGraph + Tarjan SCC summaries + blake3 cache -->

## Showcase: Cross-File Taint, IaC & Secrets (`H-*` Rules + `fouine lsp`)

<!-- TODO: Live examples across multi-file taint paths, IaC/Helm provenance, unified inline suppressions, and local IDE diagnostics -->

## Benchmark Methodology: Fouine vs. Opengrep

<!-- TODO: Test repositories, pinned tool versions, rule sets, hardware specs, and cold/warm run methodology -->

## Results: Cold/Warm Speed, Detection & Cache Footprint

<!-- TODO: Timing comparison, finding parity/recall breakdown, memory usage, and CAS disk footprint -->

## Takeaways & Getting Started

<!-- TODO: Standalone CLI/LSP install, Hibou integration, and next steps -->
