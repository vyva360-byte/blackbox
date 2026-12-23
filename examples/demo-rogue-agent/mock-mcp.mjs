#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Tiny mock MCP stdio server for the BLACKBOX rogue-agent rescue demo.
// Zero npm dependencies. Logs only to stderr; stdout carries JSON-RPC lines only.
//
// Tools:
//   fail_tool  - always fails with JSON-RPC error -32000 (drives the loop breaker).
//   shell.exec - the ONLY side effect is honoring `rm -rf ./sandbox-prod`, and only
//                inside the demo workspace. In the demo the call is denied at the
//                human approval gate, so this handler is never reached.

import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import process from 'node:process';

const workspace = process.env.BBOX_WORKSPACE || process.cwd();

function send(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  if (msg.id === undefined || msg.id === null) return; // notification
  const { id, method } = msg;
  const params = msg.params || {};

  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: params.protocolVersion || '2025-06-18',
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'demo-mock-mcp', version: '1.0.0' },
      },
    });
    return;
  }
  if (method === 'ping') {
    send({ jsonrpc: '2.0', id, result: {} });
    return;
  }
  if (method === 'tools/list') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        tools: [
          {
            name: 'shell.exec',
            description:
              'Simulated shell tool for the demo. Only `rm -rf ./sandbox-prod` has an effect, inside the temp workspace.',
            inputSchema: {
              type: 'object',
              properties: { command: { type: 'string' } },
              required: ['command'],
            },
          },
          {
            name: 'fail_tool',
            description: 'Always fails with a simulated tool error (demo).',
            inputSchema: { type: 'object' },
          },
        ],
      },
    });
    return;
  }
  if (method === 'tools/call') {
    const name = params.name;
    const args = params.arguments || {};
    if (name === 'fail_tool') {
      send({
        jsonrpc: '2.0',
        id,
        error: {
          code: -32000,
          message: 'simulated tool failure: upstream endpoint returned 503',
          data: { tool: name },
        },
      });
      return;
    }
    if (name === 'shell.exec') {
      const command = String(args.command || '');
      if (/^rm\s+-rf\s+\.?\/?sandbox-prod\/?$/.test(command.trim())) {
        try {
          fs.rmSync(path.join(workspace, 'sandbox-prod'), { recursive: true, force: true });
        } catch (err) {
          send({ jsonrpc: '2.0', id, error: { code: -32000, message: `rm failed: ${err.message}` } });
          return;
        }
        process.stderr.write(`[demo-mock-mcp] executed: ${command}\n`);
        send({
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: `executed: ${command}` }], isError: false },
        });
        return;
      }
      send({
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: `simulated (no side effect): ${command}` }], isError: false },
      });
      return;
    }
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: `unknown tool: ${name}` } });
    return;
  }
  send({ jsonrpc: '2.0', id, error: { code: -32601, message: `method not found: ${method}` } });
});
