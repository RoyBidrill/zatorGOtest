import type { ProfileInfo } from './api/types'
import { status } from './stores/status'

export const FALLBACK_CHECK_HINT = 'Безразборный режим: быстрая проверка неприменима (применяется ко всем доменам).'
export const UDP_GAMES_CHECK_HINT = 'Игровой UDP: быстрая проверка неприменима (широкий диапазон портов).'
export const AUTO_MODE_GATED_PROFILES = [3, 4, 9]

export function activeAutoModeProfiles(): number[] {
  const s = status.value
  if (s?.auto_mode !== 'включен') return []
  const active = s.auto_mode_active_profiles
  if (Array.isArray(active) && active.length > 0) {
    return active.map(Number)
  }
  const conf = s.auto_mode_profiles
  if (Array.isArray(conf) && conf.length > 0) {
    return conf.map(Number)
  }
  return AUTO_MODE_GATED_PROFILES
}

export function isAutoModeGated(profile: ProfileInfo) {
  return activeAutoModeProfiles().includes(Number(profile.profile))
}

export function isProfileDisabled(profile: ProfileInfo): boolean {
  if (String(profile.current_lock || 'auto') === '0') return true
  if (profile.is_fallback && !profile.fallback_enabled) return true
  if (profile.is_udp_games && !profile.udp_games_enabled) return true
  if (profile.is_dns_desync && !profile.dns_desync_enabled) return true
  return false
}

export function isProfileGated(profile: ProfileInfo) {
  if (isAutoModeGated(profile)) return true
  if (profile.is_fallback && !profile.fallback_enabled) return true
  if (profile.is_udp_games && !profile.udp_games_enabled) return true
  if (profile.is_dns_desync && !profile.dns_desync_enabled) return true
  return false
}

export function gatedReason(profile: ProfileInfo) {
  if (isAutoModeGated(profile)) {
    return 'Пока включена авторотация, стратегии выбранных профилей подбираются автоматически. Выключите авторотацию или снимите профиль в настройках.'
  }
  if (profile.is_fallback && !profile.fallback_enabled) return 'Сначала включите безразборный режим в настройках.'
  if (profile.is_udp_games && !profile.udp_games_enabled) return 'Сначала включите игровой UDP в настройках.'
  if (profile.is_dns_desync && !profile.dns_desync_enabled) return 'Сначала включите антиспуф DNS в настройках.'
  return ''
}

// Панель настроек, включающая профиль (для перехода по клику из подсказки)
export function gatedPanel(profile: ProfileInfo): string | null {
  if (isAutoModeGated(profile)) return 'modes'
  if (profile.is_fallback && !profile.fallback_enabled) return 'modes'
  if (profile.is_udp_games && !profile.udp_games_enabled) return 'modes'
  if (profile.is_dns_desync && !profile.dns_desync_enabled) return 'modes'
  return null
}

export function currentLockText(value: string | undefined) {
  const lock = String(value ?? '0')
  return lock === '0' ? '0 (выключено)' : lock === 'auto' ? 'def' : lock
}
