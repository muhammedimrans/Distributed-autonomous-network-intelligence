#!/usr/bin/env node
'use strict';

// Thin entry point. All logic lives in lib/launcher.js so it can be tested.
const { main } = require('../lib/launcher.js');

main(process.argv.slice(2));
