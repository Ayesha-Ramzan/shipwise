// Fixture test suite: node:test and node:assert only, no extra dependencies. Run with `npm test`.
const test = require("node:test");
const assert = require("node:assert/strict");
const { userNames, uniqueSortedNames } = require("../users");

const rows = [
  { id: 1, name: "maya" },
  { id: 2, name: "Ali" },
  { id: 3, name: "maya" },
  { id: 4 },
  { id: 5, name: "" },
];

test("userNames keeps every row in order", () => {
  assert.deepEqual(userNames(rows), ["maya", "Ali", "maya", undefined, ""]);
});

test("userNames of no rows is empty", () => {
  assert.deepEqual(userNames([]), []);
  assert.deepEqual(userNames(undefined), []);
});

test("uniqueSortedNames drops duplicates and empty names, sorts case-insensitively", () => {
  assert.deepEqual(uniqueSortedNames(rows), ["Ali", "maya"]);
});
