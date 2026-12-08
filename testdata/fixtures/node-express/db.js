// Test fixture stub: stands in for a database client so app.js needs no extra dependency.
module.exports = {
  query(_sql, callback) {
    callback(null, []);
  },
};
