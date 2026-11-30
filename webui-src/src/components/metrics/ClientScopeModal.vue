<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { updateClientScope } from '../../api/endpoints'
import { restartSuffix, showToast } from '../../stores/toast'
import Icon from '../ui/Icon.vue'

const props = defineProps<{
  open: boolean
  ip: string
  currentScope: string
  activeScope: string
  existingScopes: string[]
  maxScope: number
  scopesEnabled: boolean
}>()

const emit = defineEmits<{
  close: []
  saved: [payload: { ip: string; scope: string; restarted?: boolean }]
}>()

const visible = ref(false)
const saving = ref(false)
const markIdInput = ref('1')
const errorText = ref('')
const inputEl = ref<HTMLInputElement | null>(null)
let keyListenerAttached = false

const safeMaxScope = computed(() => {
  const n = Number(props.maxScope)
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : 255
})

const validExistingScopes = computed(() => {
  return props.existingScopes.filter((s) => {
    const m = /^mark:(\d+)$/.exec(s)
    if (!m) return false
    const id = Number(m[1])
    return Number.isInteger(id) && id >= 1 && id <= safeMaxScope.value
  })
})

const nextFreeId = computed<number | null>(() => {
  const used = new Set<number>()
  for (const s of validExistingScopes.value) {
    const m = /^mark:(\d+)$/.exec(s)
    if (m) used.add(Number(m[1]))
  }
  for (let i = 1; i <= safeMaxScope.value; i += 1) {
    if (!used.has(i)) return i
  }
  return null
})

function parseScopeId(scope: string): string {
  const m = /^mark:(\d+)$/.exec(scope)
  if (!m) return ''
  const id = Number(m[1])
  if (!Number.isInteger(id) || id < 1 || id > safeMaxScope.value) return ''
  return String(id)
}

function selectScopeChip(id: number | string) {
  markIdInput.value = String(id)
  errorText.value = ''
}

function requestClose() {
  if (saving.value) return
  emit('close')
}

function onKeydown(event: KeyboardEvent) {
  if (!props.open) return
  if (event.key === 'Escape') {
    event.preventDefault()
    requestClose()
  }
}

function attachKeyListener() {
  if (keyListenerAttached) return
  keyListenerAttached = true
  document.addEventListener('keydown', onKeydown, true)
}

function detachKeyListener() {
  if (!keyListenerAttached) return
  keyListenerAttached = false
  document.removeEventListener('keydown', onKeydown, true)
}

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) {
      visible.value = false
      detachKeyListener()
      return
    }
    errorText.value = ''
    const initial =
      parseScopeId(props.currentScope) ||
      parseScopeId(props.activeScope) ||
      (nextFreeId.value ? String(nextFreeId.value) : '1')
    markIdInput.value = initial
    visible.value = false
    attachKeyListener()
    requestAnimationFrame(() => {
      visible.value = true
      void nextTick(() => {
        inputEl.value?.focus()
        inputEl.value?.select()
      })
    })
  },
  { immediate: true },
)

watch(markIdInput, () => {
  if (errorText.value) errorText.value = ''
})

onBeforeUnmount(detachKeyListener)

async function submit() {
  if (saving.value) return
  const ip = props.ip.trim()
  const raw = String(markIdInput.value ?? '').trim()
  const id = Number(raw)
  if (!ip) {
    errorText.value = 'Не определён IP-адрес клиента'
    return
  }
  if (!/^\d+$/.test(raw) || !Number.isInteger(id) || id < 1 || id > safeMaxScope.value) {
    errorText.value = `Укажите целое число от 1 до ${safeMaxScope.value}`
    return
  }
  const targetScope = `mark:${id}`
  saving.value = true
  errorText.value = ''
  try {
    const res = await updateClientScope('add', ip, targetScope)
    showToast(`Клиент ${ip} добавлен в ${targetScope}.${restartSuffix(res)}`)
    emit('saved', { ip, scope: targetScope, restarted: res.restarted })
    emit('close')
  } catch (e) {
    const msg = (e as Error).message || 'Не удалось сохранить client scope'
    errorText.value = msg
    showToast(msg, 'error')
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      :class="['modal-overlay', { 'is-visible': visible }]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="client-scope-modal-title"
      @click.self="requestClose"
    >
      <form class="modal-card" @submit.prevent="submit">
        <h3 id="client-scope-modal-title" class="modal-title">Client Scope для клиента</h3>

        <div class="scope-ip-row">
          <span class="scope-ip-label">IP клиента</span>
          <code class="mono">{{ ip }}</code>
        </div>

        <p v-if="currentScope" class="modal-message scope-status-note">
          Сейчас назначен <code class="mono">{{ currentScope }}</code>. При сохранении другого номера клиент будет перенесён.
        </p>
        <p v-else-if="activeScope" class="modal-message scope-status-note">
          В пакетах зафиксирован <code class="mono">{{ activeScope }}</code>.
        </p>

        <div v-if="!scopesEnabled" class="notice-banner is-warn scope-warn-banner">
          <div class="scope-warn-copy">
            <strong>Client scopes сейчас выключены</strong>
            <p>Запись сохранится в <code>client_scope.tsv</code>, но правила начнут действовать только после включения.</p>
          </div>
          <router-link class="text-button" to="/settings/network#sec-scopes" @click="requestClose">
            <span>Настройки</span>
            <Icon name="arrow-right" class="icon-sm" />
          </router-link>
        </div>

        <div v-if="validExistingScopes.length || nextFreeId" class="scope-chips-block">
          <span class="field-caption">Быстрый выбор</span>
          <div class="scope-chips">
            <button
              v-for="s in validExistingScopes"
              :key="s"
              type="button"
              class="chip mono scope-pick-chip"
              :class="{ 'is-info': `mark:${String(markIdInput).trim()}` === s }"
              :disabled="saving"
              @click="selectScopeChip(s.slice(5))"
            >
              {{ s }}
            </button>
            <button
              v-if="nextFreeId"
              type="button"
              class="chip mono scope-pick-chip"
              :class="{ 'is-info': Number(markIdInput) === nextFreeId }"
              :disabled="saving"
              @click="selectScopeChip(nextFreeId)"
            >
              + Новый (mark:{{ nextFreeId }})
            </button>
          </div>
        </div>

        <div class="modal-fields">
          <label class="field">
            <span>Mark ID (1–{{ safeMaxScope }})</span>
            <input
              ref="inputEl"
              v-model="markIdInput"
              type="number"
              min="1"
              :max="safeMaxScope"
              inputmode="numeric"
              :disabled="saving"
            >
          </label>
          <p v-if="errorText" class="err-hint" role="alert">{{ errorText }}</p>
        </div>

        <p class="modal-note">
          Сохранение перезапустит службу zapret2 для применения правил фаервола и очистит текущую ленту доменов в ОЗУ.
        </p>

        <div class="modal-actions">
          <button type="button" class="ghost" :disabled="saving" @click="requestClose">Отмена</button>
          <button type="submit" class="primary" :disabled="saving" :class="{ 'is-busy': saving }">
            Сохранить
          </button>
        </div>
      </form>
    </div>
  </Teleport>
</template>

<style scoped>
.scope-ip-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  padding: 0.55rem 0.72rem;
  margin-bottom: 0.65rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-sm);
  background: var(--surface-2);
}

.scope-ip-label {
  color: var(--muted);
  font-size: 0.78rem;
  font-weight: 500;
}

.scope-status-note {
  margin-bottom: 0.6rem;
  font-size: 0.82rem;
}

.scope-warn-banner {
  margin-bottom: 0.75rem;
  padding: 0.6rem 0.75rem;
}

.scope-warn-copy {
  display: grid;
  gap: 0.18rem;
  min-width: 0;
}

.scope-warn-copy strong {
  font-size: 0.82rem;
}

.scope-warn-copy p {
  margin: 0;
  font-size: 0.77rem;
  color: var(--ink-2);
  line-height: 1.4;
}

.scope-chips-block {
  display: grid;
  gap: 0.35rem;
  margin-bottom: 0.2rem;
}

.scope-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
}

.scope-pick-chip {
  min-height: 1.7rem;
  padding: 0.18rem 0.52rem;
  font-size: 0.74rem;
}

.modal-note {
  margin: 0.55rem 0 0;
  color: var(--muted);
  font-size: 0.78rem;
  line-height: 1.42;
}
</style>
