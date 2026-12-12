// Prints the newest published suite version if it is newer than the locked one.
const { execFileSync } = require("node:child_process");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const name = "@modelcontextprotocol/conformance";
const locked = JSON.parse(readFileSync(join(__dirname, "package.json"), "utf8"))
  .devDependencies[name];
const view = (field) =>
  JSON.parse(execFileSync("npm", ["view", name, field, "--json"], { encoding: "utf8" }));
const published = view("time");
const newest = Object.values(view("dist-tags")).sort(
  (a, b) => Date.parse(published[b]) - Date.parse(published[a]),
)[0];
if (Date.parse(published[newest]) > Date.parse(published[locked])) {
  console.log(newest);
}
