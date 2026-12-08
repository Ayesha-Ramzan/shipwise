// Test fixture helpers that use lodash, kept out of app.js so tests can load them without
// starting the server. test/users.test.js covers them; fix proof runs it after upgrading lodash.
const _ = require("lodash");

// userNames returns the name of every row, in order (missing names become undefined).
function userNames(rows) {
  return _.map(rows, "name");
}

// uniqueSortedNames returns each non-empty name once, sorted case-insensitively.
function uniqueSortedNames(rows) {
  const names = _.filter(userNames(rows), (n) => typeof n === "string" && n !== "");
  return _.sortBy(_.uniq(names), (n) => n.toLowerCase());
}

module.exports = { userNames, uniqueSortedNames };
