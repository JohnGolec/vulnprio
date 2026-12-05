// A tiny example service whose package.json pins vulnerable versions (for vulnprio demos).
const express = require("express");
const _ = require("lodash");

const app = express();
app.get("/status", (req, res) => res.json(_.pick({ service: "demo", ok: true }, ["service", "ok"])));
app.listen(3000);
