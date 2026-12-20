import type { ZodType } from 'zod'
export type Information = 'contract' | 'shared' | 'report' | 'role' | 'tool' | 'reasoning' | 'event'
export type Effect = 'work' | 'read' | 'report'
export type Slot = 'role' | 'entry' | 'runtime' | 'tools' | 'archive' | 'image'
export interface RoleTools {
  mode: 'whitelist' | 'blacklist'
  ids: string[]
  registeredExtensions?: boolean
}
export interface RoleType {
  label: string
  effects?: Effect[]
  information: Information[]
  tools: RoleTools
}
export interface Role {
  type: string
  context: string
  label?: string
  enabled?: boolean
  templates?: string[]
  slots?: Slot[]
  tools?: RoleTools
  information?: Information[]
}
export interface RoleConfiguration {
  types?: Record<string, Partial<RoleType>>
  roles?: Record<string, Partial<Role>>
  activation?: Record<string, boolean>
}
export interface BoundRole extends Required<Role> {
  id: string
  source: string
  version: string
  effects: Effect[]
}
export type Profile = Record<string, BoundRole>
export class RoleDirectory {
  constructor(config?: RoleConfiguration, preloadBytes?: number)
  readonly preloadBytes: number
  registerType(id: string, type: RoleType, source?: string): () => void
  registerRole(id: string, role: Role, source?: string): () => void
  setEnabled(id: string, enabled: boolean): void
  resolve(id: string, active?: boolean): BoundRole
  frozen(id: string): BoundRole | undefined
  contexts(id: string): { context: string; templates: Record<string, unknown> }
  listTypes(): (RoleType & { id: string; source: string })[]
  list(): BoundRole[]
  profile(): Profile
}
export const ROLE_DIRECTORY: 'dynamicContextRoles'
export const bundledRoles: RoleDirectory
export const roleId: ZodType<string>
export const informationKind: ZodType<Information>
export const roleSettings: { [K in keyof Required<RoleConfiguration>]: ZodType<RoleConfiguration[K]> }
export function withRoleBinding<T>(directory: RoleDirectory, profile: Profile, run: () => T): T
export function withoutRoleBinding<T>(run: () => T): T
export function roleSession<T>(directory: RoleDirectory, run: () => T): T
export function pinRoleSession(directory: RoleDirectory, profile: Profile): void
