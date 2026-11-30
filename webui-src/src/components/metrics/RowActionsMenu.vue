<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'
import type { MetricsDPIDomainEvent } from '../../api/types'
import Icon from '../ui/Icon.vue'

const props = defineProps<{
  open: boolean
  anchorEl: HTMLElement | null
  row: (MetricsDPIDomainEvent & { count: number }) | null
  clientScopeLabel: string
  canAddClientScope: boolean
  clientScopeDisabledReason: string
  hostlistAuto: boolean
  busy: boolean
  isPostNatRow: boolean
}>()

const emit = defineEmits<{
  close: []
  'add-netrogat': [host: string]
  'add-rkn': [host: string]
  'check-host': [host: string]
  'sweep-domain': [row: MetricsDPIDomainEvent]
  'open-client-scope': [row: MetricsDPIDomainEvent]
  'filter-client': [ip: string]
  'copy-ip': [ip: string]
}>()

const menuEl = ref<HTMLElement | null>(null)
const menuPos = ref({ top: 0, left: 0, placeAbove: false })
let listenersAttached = false

function updatePosition() {
  if (!props.open || !props.anchorEl || !menuEl.value) return
  const anchorRect = props.anchorEl.getBoundingClientRect()
  const menuRect = menuEl.value.getBoundingClientRect()
  const margin = 8
  const gap = 6

  let left = anchorRect.right - menuRect.width
  const maxLeft = Math.max(margin, window.innerWidth - menuRect.width - margin)
  left = Math.min(Math.max(margin, left), maxLeft)

  const fitsBelow = anchorRect.bottom + gap + menuRect.height <= window.innerHeight - margin
  const fitsAbove = anchorRect.top - gap - menuRect.height >= margin
  const placeAbove = !fitsBelow && fitsAbove

  let top = placeAbove
    ? anchorRect.top - gap - menuRect.height
    : anchorRect.bottom + gap
  const maxTop = Math.max(margin, window.innerHeight - menuRect.height - margin)
  top = Math.min(Math.max(margin, top), maxTop)

  menuPos.value = { top, left, placeAbove }
}

function enabledItems(): HTMLButtonElement[] {
  if (!menuEl.value) return []
  return Array.from(menuEl.value.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)'))
}

function focusFirstItem() {
  const items = enabledItems()
  if (items.length) {
    items[0].focus({ preventScroll: true })
  } else {
    menuEl.value?.focus({ preventScroll: true })
  }
}

function closeAndRestoreFocus() {
  const anchor = props.anchorEl
  emit('close')
  if (anchor && anchor.isConnected) {
    anchor.focus({ preventScroll: true })
  }
}

function onDocumentKeydown(event: KeyboardEvent) {
  if (!props.open) return
  if (event.key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    closeAndRestoreFocus()
    return
  }
  if (event.key === 'Tab') {
    emit('close')
    return
  }
  const items = enabledItems()
  if (!items.length) return
  const active = document.activeElement as HTMLButtonElement | null
  const idx = active ? items.indexOf(active) : -1
  if (event.key === 'ArrowDown') {
    event.preventDefault()
    const next = idx < 0 ? 0 : (idx + 1) % items.length
    items[next].focus({ preventScroll: true })
  } else if (event.key === 'ArrowUp') {
    event.preventDefault()
    const prev = idx <= 0 ? items.length - 1 : idx - 1
    items[prev].focus({ preventScroll: true })
  } else if (event.key === 'Home') {
    event.preventDefault()
    items[0].focus({ preventScroll: true })
  } else if (event.key === 'End') {
    event.preventDefault()
    items[items.length - 1].focus({ preventScroll: true })
  }
}

function onDocumentPointerDown(event: PointerEvent) {
  if (!props.open) return
  const target = event.target as Node | null
  if (!target) return
  if (menuEl.value?.contains(target) || props.anchorEl?.contains(target)) return
  emit('close')
}

function onWindowScroll(event: Event) {
  if (!props.open) return
  const target = event.target as Node | null
  if (target && menuEl.value && (target === menuEl.value || menuEl.value.contains(target))) {
    return
  }
  emit('close')
}

function onWindowResize() {
  if (props.open) emit('close')
}

function attachListeners() {
  if (listenersAttached) return
  listenersAttached = true
  document.addEventListener('keydown', onDocumentKeydown, true)
  document.addEventListener('pointerdown', onDocumentPointerDown, true)
  window.addEventListener('scroll', onWindowScroll, true)
  window.addEventListener('resize', onWindowResize)
}

function detachListeners() {
  if (!listenersAttached) return
  listenersAttached = false
  document.removeEventListener('keydown', onDocumentKeydown, true)
  document.removeEventListener('pointerdown', onDocumentPointerDown, true)
  window.removeEventListener('scroll', onWindowScroll, true)
  window.removeEventListener('resize', onWindowResize)
}

watch(
  () => [props.open, props.anchorEl, props.row] as const,
  async ([isOpen]) => {
    if (isOpen && props.row && props.anchorEl) {
      attachListeners()
      await nextTick()
      updatePosition()
      focusFirstItem()
    } else {
      detachListeners()
    }
  },
  { immediate: true },
)

onBeforeUnmount(detachListeners)
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open && row"
      ref="menuEl"
      class="row-menu"
      :class="{ 'is-above': menuPos.placeAbove }"
      role="menu"
      tabindex="-1"
      :aria-label="`Действия для ${row.host}`"
      :style="{ top: `${menuPos.top}px`, left: `${menuPos.left}px` }"
    >
      <div class="row-menu-head">
        <span class="row-menu-host mono" :title="row.host">{{ row.host }}</span>
        <span class="row-menu-client mono" :title="row.client_ip || undefined">
          {{ row.client_ip || (isPostNatRow ? 'post-NAT' : 'IP не определён') }}
        </span>
      </div>

      <div class="row-menu-group" role="group" aria-label="Домен">
        <div class="row-menu-label">Домен</div>
        <button
          type="button"
          role="menuitem"
          class="row-menu-item"
          :disabled="busy"
          @click="emit('add-netrogat', row.host)"
        >
          <Icon name="plus" class="icon-sm" />
          <span>В исключения (netrogat)</span>
        </button>
        <button
          type="button"
          role="menuitem"
          class="row-menu-item"
          :title="hostlistAuto ? 'Autohostlist включён — добавит вручную в custom_rkn' : 'Добавить в custom_rkn'"
          :disabled="busy"
          @click="emit('add-rkn', row.host)"
        >
          <Icon name="plus" class="icon-sm" />
          <span>В список RKN (custom_rkn)</span>
        </button>
        <button
          type="button"
          role="menuitem"
          class="row-menu-item"
          :disabled="busy"
          @click="emit('check-host', row.host)"
        >
          <Icon name="shield" class="icon-sm" />
          <span>Проверить доступность</span>
        </button>
        <button
          v-if="row.proto !== 'udp'"
          type="button"
          role="menuitem"
          class="row-menu-item"
          :disabled="busy"
          @click="emit('sweep-domain', row)"
        >
          <Icon name="sweep" class="icon-sm" />
          <span>Подобрать стратегию</span>
        </button>
      </div>

      <div class="row-menu-sep" role="separator" />

      <div class="row-menu-group" role="group" aria-label="Клиент">
        <div class="row-menu-label">Клиент</div>
        <button
          type="button"
          role="menuitem"
          class="row-menu-item"
          :disabled="!canAddClientScope || busy"
          @click="emit('open-client-scope', row)"
        >
          <Icon name="sliders" class="icon-sm" />
          <span class="row-menu-item-body">
            <span>
              {{ clientScopeLabel ? `Изменить Client Scope (${clientScopeLabel})…` : 'Добавить в Client Scopes…' }}
            </span>
            <small v-if="!canAddClientScope && clientScopeDisabledReason" class="menu-item-hint">
              {{ clientScopeDisabledReason }}
            </small>
          </span>
        </button>
        <button
          v-if="row.client_ip"
          type="button"
          role="menuitem"
          class="row-menu-item"
          :disabled="busy"
          @click="emit('filter-client', row.client_ip)"
        >
          <Icon name="search" class="icon-sm" />
          <span>Фильтровать по клиенту</span>
        </button>
        <button
          v-if="row.client_ip"
          type="button"
          role="menuitem"
          class="row-menu-item"
          @click="emit('copy-ip', row.client_ip)"
        >
          <Icon name="copy" class="icon-sm" />
          <span>Скопировать IP</span>
        </button>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.row-menu {
  position: fixed;
  z-index: var(--z-dropdown);
  width: min(17.5rem, calc(100vw - 16px));
  max-height: calc(100dvh - 16px);
  overflow-y: auto;
  padding: 0.35rem;
  border: 1px solid var(--line-strong);
  border-radius: var(--radius-md);
  background: var(--surface);
  color: var(--ink);
  box-shadow: var(--shadow-modal), var(--inner-highlight);
  transform-origin: top right;
  animation: row-menu-enter 150ms var(--ease);
}

.row-menu.is-above {
  transform-origin: bottom right;
}

@keyframes row-menu-enter {
  from {
    opacity: 0;
    transform: translateY(-4px) scale(0.98);
  }
  to {
    opacity: 1;
    transform: translateY(0) scale(1);
  }
}

.row-menu-head {
  display: grid;
  gap: 0.14rem;
  padding: 0.4rem 0.55rem 0.45rem;
  margin-bottom: 0.2rem;
  border-bottom: 1px solid var(--line);
}

.row-menu-host {
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--ink);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.row-menu-client {
  font-size: 0.72rem;
  color: var(--muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.row-menu-group {
  display: grid;
  gap: 0.1rem;
}

.row-menu-label {
  padding: 0.25rem 0.55rem 0.12rem;
  color: var(--muted);
  font-size: 0.68rem;
  font-weight: 650;
  text-transform: uppercase;
  letter-spacing: 0.06em;
}

.row-menu-sep {
  height: 1px;
  margin: 0.3rem 0.2rem;
  background: var(--line);
}

.row-menu-item {
  width: 100%;
  min-height: 2rem;
  padding: 0.38rem 0.55rem;
  border: 0;
  border-radius: var(--radius-xs);
  background: transparent;
  color: var(--ink);
  justify-content: flex-start;
  align-items: flex-start;
  gap: 0.5rem;
  font-size: 0.81rem;
  font-weight: 500;
  line-height: 1.32;
  text-align: left;
  white-space: normal;
  box-shadow: none;
}

.row-menu-item .icon-sm {
  margin-top: 0.12rem;
  color: var(--muted);
}

.row-menu-item:hover:not(:disabled),
.row-menu-item:focus-visible:not(:disabled) {
  border: 0;
  background: var(--surface-hover);
  color: var(--ink);
  outline: none;
}

.row-menu-item:focus-visible:not(:disabled) {
  box-shadow: inset 0 0 0 2px var(--accent-ring);
}

.row-menu-item:hover:not(:disabled) .icon-sm,
.row-menu-item:focus-visible:not(:disabled) .icon-sm {
  color: var(--accent);
}

.row-menu-item:active:not(:disabled) {
  transform: scale(0.99);
}

.row-menu-item:disabled {
  opacity: 0.58;
  cursor: not-allowed;
}

.row-menu-item-body {
  display: grid;
  gap: 0.12rem;
  min-width: 0;
}

.menu-item-hint {
  font-size: 0.72rem;
  font-weight: 400;
  color: var(--muted);
  line-height: 1.3;
}

@media (prefers-reduced-motion: reduce) {
  .row-menu {
    animation: none;
  }
}
</style>
