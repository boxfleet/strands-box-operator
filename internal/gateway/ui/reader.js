"use strict";

// Reads policy text into plain lists for the pages. A rule of a shape it does not know is counted
// in `unread` and never guessed: the page then points to the source.

const RULE = /((?:@\w+\("[^"]*"\)\s*)*)(permit|forbid)\s*\(([^;]*);/g;
const GROUPS = ["net", "cmd", "file"];
const NET_ACTIONS = ["net:connect", "http:request", "websocket:connect"];

const groupOf = (action) => (NET_ACTIONS.includes(action) ? "net"
  : action === "shell:exec" ? "cmd" : action.startsWith("fs:") ? "file" : "other");
const firstSentence = (text) => (text.match(/^.*?[.!?](?=\s|$)/) || [text])[0];
const fileActions = (actions) => actions.filter((action) => action.startsWith("fs:"))
  .map((action) => action.slice(3)).join(", ");

function readRule(marks, effect, body) {
  const split = body.indexOf(")");
  const scope = split < 0 ? body : body.slice(0, split);
  const rest = split < 0 ? "" : body.slice(split + 1);
  const actions = [...scope.matchAll(/Box::Action::"([^"]+)"/g)].map((match) => match[1]);
  const groups = actions.length ? [...new Set(actions.map(groupOf))] : GROUPS;
  const conditional = /\b(when|unless)\b/.test(rest);
  const unless = /\bunless\s*\{/.test(rest);
  // A forbid with a second condition, such as a method, stops only a part of what the site offers.
  const narrowed = rest.includes("&&");
  // "unless { host == … }" alone forbids every other site. After a "when", it is only an exception
  // to that condition.
  const before = unless ? rest.slice(0, rest.search(/\bunless\s*\{/)) : rest;
  const whenHosts = [...new Set([...before.matchAll(/host == "([^"]+)"/g)].map((match) => match[1]))];
  const hosts = [...new Set([...rest.matchAll(/host == "([^"]+)"/g)].map((match) => match[1]))];
  const subdomains = new Set([...rest.matchAll(/host like "\*\.([^"]+)"/g)].map((match) => match[1]));
  const paths = [...new Set([...rest.matchAll(/path (?:==|like) "([^"]+)"/g)].map((match) => match[1]))];
  const methods = [...new Set([...rest.matchAll(/method == "([^"]+)"/g)].map((match) => match[1]))];
  const written = (marks.match(/@description\("([^"]*)"\)/) || [])[1] || "";
  const note = /@id\("ui_(allow|block)_/.test(marks) ? "" : firstSentence(written);
  const allow = effect === "permit";
  const wall = unless && !/\bwhen\s*\{/.test(before) && hosts.length > 0;
  const items = [];
  const add = (group, what, more) => items.push({ group, effect: allow ? "allow" : "forbid", what, note: "", ...more });

  for (const group of groups) {
    if (group === "net" && allow) {
      const requests = actions.length === 0 || actions.some((action) => action !== "net:connect");
      if (hosts.length) {
        const readOnly = requests && methods.length === 1 && methods[0] === "GET";
        for (const host of hosts) add("net", host, { note: readOnly ? "read only (GET)" : "", requests });
      } else if (!conditional) {
        add("net", requests ? "Any site" : "A connection to any address", { any: requests, transport: !requests });
      } else if (!requests) {
        add("net", "A connection to any address", { transport: true });
      }
    } else if (group === "net") {
      if (wall) add("net", "Every site but " + hosts.join(", "), { only: hosts, note });
      else if (unless && !whenHosts.length) { if (note) add("net", note); }
      else if (hosts.length && (narrowed || unless)) add("net", note || "A part of " + whenHosts.join(", "), { note: note ? "on " + whenHosts.join(", ") : "" });
      else if (hosts.length) for (const host of hosts) add("net", host, { note, subdomains: subdomains.has(host) });
      else if (note) add("net", note);
      else if (!conditional) add("net", "Every site");
    } else if (group === "cmd") {
      if (!conditional) add("cmd", allow ? "Any command" : "Every command", { any: allow, note });
      else if (note) add("cmd", note);
    } else if (group === "file") {
      const does = fileActions(actions);
      if (paths.length) for (const path of paths) add("file", path, { note: allow ? does : note || does });
      else if (!conditional) add("file", allow ? "Any file" : "Every file", { note: does ? "to " + does : note });
      else if (note) add("file", note);
    } else if (!conditional || note) {
      add("other", note || actions.filter((action) => groupOf(action) === "other").join(", "));
    }
  }
  return items;
}

// readRules gives the items of one policy text, each host or path one time, and the count of rules
// that it could not put in words.
function readRules(text) {
  const items = [];
  let unread = 0;
  for (const [, marks, effect, body] of (text || "").matchAll(RULE)) {
    const found = readRule(marks, effect, body);
    if (!found.length) unread += 1;
    for (const item of found) {
      const same = items.find((kept) => kept.group === item.group && kept.effect === item.effect && kept.what === item.what);
      if (!same) items.push(item);
      else Object.assign(same, { note: same.note || item.note, requests: same.requests || item.requests });
    }
  }
  // A permit to connect matters only when no rule names the sites of the requests.
  const named = items.some((item) => item.group === "net" && item.effect === "allow" && !item.transport);
  return { items: items.filter((item) => !(item.transport && named)), unread };
}

const stops = (forbid, host) => (forbid.only ? !forbid.only.includes(host)
  : forbid.what === host || (forbid.subdomains && host.endsWith("." + forbid.what)));

// effectiveRules joins the rules of every policy and guard of one agent. A forbid wins over a
// permit, so an allowed site that a forbid stops carries the name of the rule that stops it.
function effectiveRules(parts) {
  const items = [];
  let unread = 0;
  for (const part of parts) {
    const read = readRules(part.text);
    unread += read.unread;
    for (const item of read.items) items.push({ ...item, source: part.name, guard: part.guard });
  }
  const forbids = items.filter((item) => item.effect === "forbid" && item.group === "net");
  const stopOf = (host) => forbids.find((forbid) => stops(forbid, host));
  const wall = forbids.find((forbid) => forbid.only);
  const left = [];
  for (const item of items) {
    if (item.effect !== "allow" || item.group !== "net") continue;
    if (!item.any && !item.transport) {
      const stop = stopOf(item.what);
      if (stop) item.stoppedBy = stop.source;
    } else if (wall) {
      // "Any site" under a forbid of every site but a list is only the sites of that list.
      item.stoppedBy = wall.source;
      for (const host of wall.only) {
        const named = (kept) => kept.group === "net" && kept.effect === "allow" && kept.what === host;
        if (items.some(named) || left.some(named)) continue;
        left.push({ group: "net", effect: "allow", what: host, source: item.source, guard: item.guard, stoppedBy: stopOf(host)?.source });
      }
    }
  }
  return { items: items.concat(left), unread };
}

// countsOf sums the items for the one-line summary of a card.
function countsOf(items) {
  const allowed = (group) => items.filter((item) => item.group === group && item.effect === "allow" && !item.stoppedBy);
  const net = allowed("net");
  return {
    anySite: net.some((item) => item.any),
    sites: net.filter((item) => !item.any && !item.transport).length,
    anyCommand: allowed("cmd").some((item) => item.any),
    forbidden: items.filter((item) => item.effect === "forbid").length,
  };
}
