import presetText from './policies/context-templates.json' with {type:'json'}
import roles from './policies/roles.json' with { type: 'json' }
// SPDX-License-Identifier: GPL-3.0-only
import { z } from 'zod'

const text = z.string().trim().min(1)
export const unitBaselineSchema = z.object({
  conditions: z.array(text), objective: text,
  executionCriteria: z.array(text).min(1), acceptanceCriteria: z.array(text).min(1),
  facts: z.array(text),
}).strict()

export const ROOT_SETUP = presetText.ROOT_SETUP

export const UNIT_PLANNING = presetText.UNIT_PLANNING

export const unitDuties = Object.freeze(Object.fromEntries(Object.entries(roles.roles).map(([id,row])=>[id,row.context])))
