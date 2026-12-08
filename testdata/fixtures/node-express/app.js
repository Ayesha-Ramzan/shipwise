// DELIBERATELY VULNERABLE test fixture for Shipwise e2e tests. Do not copy, do not deploy.
const express = require("express");
const db = require("./db");
const { userNames } = require("./users");
const config = require("./config");

const app = express();

// VULNERABLE (SQL injection): the query string value is concatenated into the SQL text.
app.get("/users", (req, res) => {
  const sql = "SELECT id, name FROM users WHERE name = '" + req.query.name + "'";
  db.query(sql, (err, rows) => {
    if (err) {
      return res.status(500).send("error");
    }
    res.json(userNames(rows));
  });
});

app.listen(config.port);
