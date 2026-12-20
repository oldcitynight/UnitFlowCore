#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import { RoleDirectory } from '../engine/workflow/roles.mjs'
import { profileDeclaration } from '../engine/workflow/profile.mjs'

const [file, output] = process.argv.slice(2)
const policy = file ? JSON.parse(fs.readFileSync(file, 'utf8')) : {}
const roles = new RoleDirectory(policy.rolePolicy ?? policy)
const declaration = profileDeclaration(Object.keys(roles.profile()))
if (output) fs.writeFileSync(output, declaration)
else process.stdout.write(declaration)
