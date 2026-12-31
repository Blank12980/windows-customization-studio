//! Стилизация XAML-деревьев Проводника (WinUI 3) и панели задач (UWP XAML).
//!
//! Каждое изменение свойства запоминается в `modified` для мгновенного и полного
//! отката через `ClearProperty`, если пользователь выключил эффект или закрыл Такт.

use crate::ipc::{self, ShellConfig};
use crate::xaml::{
    self, IMicrosoftDispatcherQueue, IMicrosoftDispatcherQueueHandler,
    IMicrosoftDispatcherQueueHandler_Impl, IVisualTreeService, IVisualTreeServiceCallback,
    IWindowsDispatcherQueue, IWindowsDispatcherQueueHandler, IWindowsDispatcherQueueHandler_Impl,
    IXamlDiagnostics, InstanceHandle, MUTATION_ADD,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use windows::UI::Core::{CoreDispatcher, CoreDispatcherPriority, DispatchedHandler};
use windows::Win32::Foundation::S_OK;
use windows::core::{HRESULT, IInspectable, Interface, implement};

const APPLY_CHUNK_SIZE: usize = 16;

#[derive(Clone, Debug)]
struct NodeInfo {
    parent: InstanceHandle,
    type_name: String,
    name: String,
}

struct HeldWatcher(Option<IVisualTreeServiceCallback>);

unsafe impl Send for HeldWatcher {}

#[derive(Clone)]
struct TreeEntry {
    id: usize,
    // Ноль у подписки, ненулевой у очереди отдельного окна WinUI.
    ui_thread: u32,
    is_winui3: bool,
    service: IVisualTreeService,
    dispatcher: Option<IInspectable>,
    watcher: Arc<Mutex<HeldWatcher>>,
    apply_scheduled: Arc<AtomicBool>,
    lookup_failed: Arc<AtomicBool>,
    controls_ready: Arc<AtomicBool>,
    detached: Arc<AtomicBool>,
    replaced: Arc<AtomicBool>,
    modified_count: Arc<AtomicU32>,
    inner: Arc<Mutex<TreeState>>,
}

impl TreeEntry {
    fn is_detached(&self) -> bool {
        self.detached.load(Ordering::Acquire) || self.replaced.load(Ordering::Acquire)
    }
}

// `IVisualTreeService`, `IVisualTreeServiceCallback` и `IInspectable` безопасны для
// хранения и постановки задач через их собственные методы диспетчеризации.
unsafe impl Send for TreeEntry {}
unsafe impl Sync for TreeEntry {}

struct TreeState {
    nodes: HashMap<InstanceHandle, NodeInfo>,
    children: HashMap<InstanceHandle, Vec<InstanceHandle>>,
    /// Отложенная очередь дескрипторов для пакетной стилизации на диспетчере XAML.
    pending_apply: VecDeque<InstanceHandle>,
    pending_set: HashSet<InstanceHandle>,
    candidates: HashSet<InstanceHandle>,
    /// `(handle, prop_name) -> (prop_index, last_value)`, для отката и дедупликации.
    modified: BTreeMap<(InstanceHandle, &'static str), (u32, String)>,
    // Локальная кисть панели команд, которую ClearProperty сам не возвращает.
    command_brushes: HashMap<InstanceHandle, InstanceHandle>,
    /// Положительный кэш `(type_name, prop_name) -> prop_index`.
    /// Отсутствие свойства на одном узле не кэшируется, чтобы не отравлять другие узлы типа.
    prop_cache: HashMap<(String, &'static str), u32>,
}

impl TreeState {
    fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            children: HashMap::new(),
            pending_apply: VecDeque::new(),
            pending_set: HashSet::new(),
            candidates: HashSet::new(),
            modified: BTreeMap::new(),
            command_brushes: HashMap::new(),
            prop_cache: HashMap::new(),
        }
    }

    fn detach_child(&mut self, parent: InstanceHandle, child: InstanceHandle) {
        if let Some(list) = self.children.get_mut(&parent) {
            list.retain(|&h| h != child);
            if list.is_empty() {
                self.children.remove(&parent);
            }
        }
    }

    fn enqueue_candidates_from(&mut self, root: InstanceHandle, is_winui3: bool) -> bool {
        const MAX_DEPTH: usize = 10;
        const MAX_VISITED: usize = 256;
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        queue.push_back((root, 0usize));
        visited.insert(root);
        let mut queued_any = false;
        while let Some((h, depth)) = queue.pop_front() {
            if self.candidates.contains(&h)
                && let Some(info) = self.nodes.get(&h)
                && (!is_winui3 || is_winui3_target_in_scope(self, h, info))
                && self.pending_set.insert(h)
            {
                self.pending_apply.push_back(h);
                queued_any = true;
            }
            if depth < MAX_DEPTH
                && visited.len() < MAX_VISITED
                && let Some(kids) = self.children.get(&h)
            {
                for &child in kids {
                    if visited.len() >= MAX_VISITED {
                        break;
                    }
                    if visited.insert(child) {
                        queue.push_back((child, depth + 1));
                    }
                }
            }
        }
        queued_any
    }

    fn requeue(&mut self) {
        for &h in &self.candidates {
            if self.pending_set.insert(h) {
                self.pending_apply.push_back(h);
            }
        }
    }

    fn properties(&self, handle: InstanceHandle) -> impl Iterator<Item = (&'static str, u32)> + '_ {
        self.modified
            .range((handle, "")..)
            .take_while(move |((h, _), _)| *h == handle)
            .map(|((_, name), (idx, _))| (*name, *idx))
    }

    fn has_ancestor(
        &self,
        mut handle: InstanceHandle,
        max_hops: usize,
        pred: impl Fn(&NodeInfo) -> bool,
    ) -> bool {
        for _ in 0..max_hops {
            let Some(info) = self.nodes.get(&handle) else {
                return false;
            };
            if info.parent == 0 {
                return false;
            }
            let Some(parent) = self.nodes.get(&info.parent) else {
                return false;
            };
            if pred(parent) {
                return true;
            }
            handle = info.parent;
        }
        false
    }
}

static TREES: Mutex<Vec<TreeEntry>> = Mutex::new(Vec::new());
static NEXT_TREE_ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

fn is_interesting_node(is_winui3: bool, type_name: &str, name: &str) -> bool {
    if is_winui3 {
        name.contains("CommandBar")
            || name.contains("Tab")
            || name.contains("NavigationBar")
            || name.contains("AddressBar")
            || name.contains("Breadcrumb")
            || matches!(
                name,
                "PrimaryCommandBar"
                    | "MainGrid"
                    | "ContentRoot"
                    | "RootGrid"
                    | "BackgroundBorder"
                    | "LayoutRoot"
                    | "HeaderContainer"
                    | "LeftRadiusRenderArc"
                    | "RightRadiusRenderArc"
                    | "SelectedBackgroundPath"
            )
            || type_name.ends_with("CommandBarControl")
            || type_name.ends_with("CommandBar")
            || type_name.ends_with("TabView")
            || type_name.ends_with("TabViewListView")
            || type_name.ends_with("TabViewItem")
            || type_name.ends_with("NavigationBarControl")
            || type_name.ends_with("AutoSuggestBox")
            || type_name.ends_with("Border")
            || type_name.ends_with("Rectangle")
    } else {
        matches!(
            name,
            "BackgroundFill" | "BackgroundStroke" | "RunningIndicator"
        ) || matches!(
            type_name,
            "Taskbar.TaskbarFrame" | "Taskbar.TaskListButton" | "SystemTray.SystemTrayFrame"
        )
    }
}

pub fn has_active_tree(is_winui3: bool, dispatcher: &Option<IInspectable>) -> bool {
    let Ok(guard) = TREES.lock() else {
        return false;
    };
    guard.iter().any(|t| {
        !t.detached.load(Ordering::Acquire)
            && t.is_winui3 == is_winui3
            && match (&t.dispatcher, dispatcher) {
                (Some(a), Some(b)) => a.as_raw() == b.as_raw(),
                (None, None) => true,
                _ => false,
            }
    })
}

pub fn register_tree(
    is_winui3: bool,
    service: IVisualTreeService,
    dispatcher: Option<IInspectable>,
) -> usize {
    let id = NEXT_TREE_ID.fetch_add(1, Ordering::Relaxed);
    let entry = TreeEntry {
        id,
        ui_thread: 0,
        is_winui3,
        service,
        dispatcher,
        watcher: Arc::new(Mutex::new(HeldWatcher(None))),
        apply_scheduled: Arc::new(AtomicBool::new(false)),
        lookup_failed: Arc::new(AtomicBool::new(false)),
        controls_ready: Arc::new(AtomicBool::new(false)),
        detached: Arc::new(AtomicBool::new(false)),
        replaced: Arc::new(AtomicBool::new(false)),
        modified_count: Arc::new(AtomicU32::new(0)),
        inner: Arc::new(Mutex::new(TreeState::new())),
    };
    if let Ok(mut guard) = TREES.lock() {
        guard.push(entry);
    }
    sync_tree_status();
    id
}

pub fn set_tree_watcher(tree_id: usize, watcher: IVisualTreeServiceCallback) -> bool {
    let entry = TREES
        .lock()
        .ok()
        .and_then(|g| g.iter().find(|t| t.id == tree_id).cloned());
    if let Some(entry) = entry
        && let Ok(mut slot) = entry.watcher.lock()
        && !entry.detached.load(Ordering::Acquire)
    {
        slot.0 = Some(watcher);
        return true;
    }
    false
}

pub fn remove_tree(tree_id: usize) {
    if let Ok(mut guard) = TREES.lock() {
        guard.retain(|t| {
            if t.id == tree_id {
                t.detached.store(true, Ordering::Release);
            }
            t.id != tree_id
        });
    }
    sync_tree_status();
}

fn command_surface(info: &NodeInfo) -> bool {
    matches!(
        info.name.as_str(),
        "FileExplorerCommandBar"
            | "CommandBarControlRootGrid"
            | "PrimaryCommandBar"
            | "CommandBarFrame"
            | "CommandBarGrid"
            | "ExplorerCommandBar"
            | "CommandBarBackground"
    ) || info.type_name.ends_with("CommandBarControl")
        || (info.type_name.ends_with("CommandBar") && info.name != "NavigationCommands")
}

fn is_winui3_target_in_scope(state: &TreeState, handle: InstanceHandle, info: &NodeInfo) -> bool {
    if command_surface(info) || state.has_ancestor(handle, 10, command_surface) {
        return true;
    }
    let in_tab = info.type_name.ends_with("TabView")
        || info.type_name.ends_with("TabViewListView")
        || info.type_name.ends_with("TabViewItem")
        || state.has_ancestor(handle, 6, |p| {
            p.type_name.ends_with("TabView") || p.type_name.ends_with("TabViewItem")
        });
    if in_tab {
        return true;
    }
    info.type_name.ends_with("NavigationBarControl")
        || info.name == "NavigationBarControlRootGrid"
        || state.has_ancestor(handle, 5, |p| {
            p.type_name.ends_with("NavigationBarControl")
                || p.name == "NavigationBarControlRootGrid"
        })
}

fn schedule_chunk_apply(entry: &TreeEntry) {
    if entry.is_detached() || SHUTTING_DOWN.load(Ordering::Acquire) {
        return;
    }
    if entry.dispatcher.is_none() {
        return;
    }
    if entry.apply_scheduled.swap(true, Ordering::AcqRel) {
        return;
    }
    if !dispatch_on_tree(entry, move |e| {
        e.apply_scheduled.store(false, Ordering::Release);
        process_pending_chunk(&e);
    }) {
        crate::log("Диспетчер XAML не принял задачу оформления");
        entry.apply_scheduled.store(false, Ordering::Release);
    }
}

fn process_pending_chunk(entry: &TreeEntry) {
    if entry.is_detached() || SHUTTING_DOWN.load(Ordering::Acquire) {
        return;
    }
    let cfg = ipc::cached_config();
    if cfg.active == 0
        || (entry.is_winui3 && cfg.explorer_enabled == 0)
        || (!entry.is_winui3 && cfg.taskbar_xaml_enabled == 0)
    {
        return;
    }

    if entry.is_winui3 && !entry.controls_ready.swap(true, Ordering::AcqRel) {
        crate::explorer_ui::attach_current_explorers();
    }

    // 1. Под кратким мьютексом планируем до APPLY_CHUNK_SIZE узлов (без COM-вызовов!).
    let (ops, has_more, originals) = {
        let Ok(mut state) = entry.inner.lock() else {
            return;
        };
        let take_n = state.pending_apply.len().min(APPLY_CHUNK_SIZE);
        let batch: Vec<InstanceHandle> = state.pending_apply.drain(..take_n).collect();
        for &h in &batch {
            state.pending_set.remove(&h);
        }
        let mut ops = PropertyPlan::default();
        for h in batch {
            plan_node_props(entry.is_winui3, &state, h, &cfg, &mut ops);
        }
        let originals = if ops.clears.is_empty() {
            HashMap::new()
        } else {
            state.command_brushes.clone()
        };
        (ops, !state.pending_apply.is_empty(), originals)
    };

    // 2. Вне мьютекса выполняем COM-вызовы XAML Diagnostics.
    let mut newly_resolved: HashMap<(String, &'static str), u32> = HashMap::new();
    let mut applied_updates: Vec<(InstanceHandle, &'static str, u32, String)> = Vec::new();
    let mut cleared = Vec::new();
    let mut brush_updates = Vec::new();
    for (handle, name, idx) in ops.clears {
        if entry.is_detached() || SHUTTING_DOWN.load(Ordering::Acquire) {
            break;
        }
        let original = originals
            .get(&handle)
            .copied()
            .filter(|_| name == "Background");
        if xaml::restore_value(&entry.service, handle, idx, original) {
            cleared.push((handle, name));
        }
    }

    for op in ops.writes {
        if entry.is_detached() || SHUTTING_DOWN.load(Ordering::Acquire) {
            break;
        }
        let prop_idx = match op.cached_index {
            Some(idx) => Some(idx),
            None => {
                let key = (op.type_name.clone(), op.prop_name);
                if let Some(&cached) = newly_resolved.get(&key) {
                    Some(cached)
                } else {
                    // Ошибка или отсутствие свойства на конкретном узле не кэшируется.
                    match xaml::find_property_index(&entry.service, op.handle, op.prop_name) {
                        Ok(Some(idx)) => {
                            newly_resolved.insert(key, idx);
                            Some(idx)
                        }
                        Ok(None) => None,
                        Err(error) => {
                            if entry
                                .lookup_failed
                                .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
                                .is_ok()
                            {
                                crate::log(format!(
                                    "Не удалось получить свойство XAML {}.{}: {error}",
                                    op.type_name, op.prop_name
                                ));
                            }
                            None
                        }
                    }
                }
            }
        };
        let Some(idx) = prop_idx else { continue };
        let original = if op.save_brush {
            xaml::original_value(&entry.service, op.handle, idx)
        } else {
            None
        };
        if xaml::set_property_value(&entry.service, op.handle, idx, op.value_type, &op.value_str) {
            if let Some(value) = original {
                brush_updates.push((op.handle, value));
            }
            applied_updates.push((op.handle, op.prop_name, idx, op.value_str));
        }
    }

    // 3. Под кратким мьютексом сохраняем кэш индексов и изменённые свойства.
    let still_more = {
        let Ok(mut state) = entry.inner.lock() else {
            return;
        };
        for (k, v) in newly_resolved {
            state.prop_cache.insert(k, v);
        }
        for key in cleared {
            state.modified.remove(&key);
            if key.1 == "Background" {
                state.command_brushes.remove(&key.0);
            }
        }
        for (handle, value) in brush_updates {
            if state.nodes.contains_key(&handle) {
                state.command_brushes.entry(handle).or_insert(value);
            }
        }
        for (h, prop, idx, val) in applied_updates {
            if state.nodes.contains_key(&h) {
                state.modified.insert((h, prop), (idx, val));
            }
        }
        entry
            .modified_count
            .store(state.modified.len() as u32, Ordering::Release);
        has_more || !state.pending_apply.is_empty()
    };

    // 4. Обновляем статус и при необходимости ставим в очередь следующую порцию.
    sync_tree_status();
    if still_more {
        schedule_chunk_apply(entry);
    }
}

fn change_target(tree_id: usize, thread: u32, adding: bool) -> Option<TreeEntry> {
    let (existing, root) = {
        let entries = TREES.lock().ok()?;
        let found = entries
            .iter()
            .find(|e| e.id == tree_id && (!e.is_winui3 || e.ui_thread == thread))
            .cloned();
        if let Some(entry) = found {
            if !adding || !entry.is_winui3 || entry.dispatcher.is_none() {
                return Some(entry);
            }
            let root = entries
                .iter()
                .find(|e| e.id == tree_id && e.ui_thread == 0)
                .cloned();
            (Some(entry), root)
        } else {
            if !adding {
                return None;
            }
            let root = entries
                .iter()
                .find(|e| e.id == tree_id && e.ui_thread == 0)?
                .clone();
            (None, Some(root))
        }
    };
    let root = root?;
    // В одном процессе Проводника у разных окон могут быть разные очереди.
    // Также TID мог быть переиспользован новым окном с другим DispatcherQueue.
    let live_dispatcher = match xaml::current_dispatcher() {
        Ok(Some(queue)) => Some(queue),
        Ok(None) => None,
        Err(err) => {
            crate::log(format!("Очередь текущего окна WinUI недоступна: {err}"));
            None
        }
    };
    if let Some(prev) = &existing {
        let changed = match (&prev.dispatcher, &live_dispatcher) {
            (Some(old), Some(live)) => old.as_raw() != live.as_raw(),
            _ => false,
        };
        if !changed {
            return existing;
        }
    }
    let dispatcher = live_dispatcher.or_else(|| root.dispatcher.clone());
    let child = TreeEntry {
        id: tree_id,
        ui_thread: thread,
        is_winui3: true,
        service: root.service.clone(),
        dispatcher,
        watcher: Arc::new(Mutex::new(HeldWatcher(None))),
        apply_scheduled: Arc::new(AtomicBool::new(false)),
        lookup_failed: Arc::new(AtomicBool::new(false)),
        controls_ready: Arc::new(AtomicBool::new(false)),
        detached: Arc::clone(&root.detached),
        replaced: Arc::new(AtomicBool::new(false)),
        modified_count: Arc::new(AtomicU32::new(0)),
        inner: Arc::new(Mutex::new(TreeState::new())),
    };
    let mut entries = TREES.lock().ok()?;
    if root.detached.load(Ordering::Acquire) {
        return None;
    }
    if let Some(prev) = existing {
        if let Some(pos) = entries
            .iter()
            .position(|e| e.id == tree_id && e.ui_thread == thread)
        {
            if Arc::ptr_eq(&entries[pos].inner, &prev.inner) {
                let removed = entries.swap_remove(pos);
                removed.replaced.store(true, Ordering::Release);
            } else {
                // Параллельный вызов уже заменил устаревшую запись.
                return Some(entries[pos].clone());
            }
        }
    } else if let Some(already) = entries
        .iter()
        .find(|e| e.id == tree_id && e.ui_thread == thread)
    {
        return Some(already.clone());
    }
    entries.push(child.clone());
    Some(child)
}

fn record_tree_change(
    entry: &TreeEntry,
    parent: InstanceHandle,
    handle: InstanceHandle,
    type_name: String,
    name: String,
    mutation: i32,
    enqueue: bool,
) {
    if entry.is_detached() {
        return;
    }
    if mutation == MUTATION_ADD {
        let interesting = is_interesting_node(entry.is_winui3, &type_name, &name);
        let mut should_schedule = false;
        if let Ok(mut state) = entry.inner.lock() {
            if let Some(old_parent) = state.nodes.get(&handle).map(|old| old.parent)
                && old_parent != parent
            {
                state.detach_child(old_parent, handle);
            }
            let stale_props: Vec<_> = state.properties(handle).map(|(p, _)| p).collect();
            for prop in stale_props {
                state.modified.remove(&(handle, prop));
            }
            entry
                .modified_count
                .store(state.modified.len() as u32, Ordering::Release);
            let info = NodeInfo {
                parent,
                type_name,
                name,
            };
            state.nodes.insert(handle, info);
            if parent != 0 && parent != handle {
                let kids = state.children.entry(parent).or_default();
                if !kids.contains(&handle) {
                    kids.push(handle);
                }
            }
            if interesting {
                state.candidates.insert(handle);
            } else {
                state.candidates.remove(&handle);
            }
            if enqueue {
                should_schedule = state.enqueue_candidates_from(handle, entry.is_winui3);
            }
        }
        if should_schedule {
            schedule_chunk_apply(entry);
        }
    } else if let Ok(mut state) = entry.inner.lock() {
        if let Some(old) = state.nodes.remove(&handle) {
            state.detach_child(old.parent, handle);
        }
        if state.children.get(&handle).is_some_and(Vec::is_empty) {
            state.children.remove(&handle);
        }
        state.command_brushes.remove(&handle);
        state.candidates.remove(&handle);
        // Запись в очереди можно оставить: при обработке отсутствующий узел
        // не создаёт операций, а при повторном добавлении будет взят новый.
        let names: Vec<_> = state.properties(handle).map(|(name, _)| name).collect();
        for name in names {
            state.modified.remove(&(handle, name));
        }
        entry
            .modified_count
            .store(state.modified.len() as u32, Ordering::Release);
    }
}

pub fn on_tree_change(
    tree_id: usize,
    parent: InstanceHandle,
    handle: InstanceHandle,
    type_name: String,
    name: String,
    mutation: i32,
) {
    if SHUTTING_DOWN.load(Ordering::Acquire) {
        return;
    }
    let thread = unsafe { windows::Win32::System::Threading::GetCurrentThreadId() };
    let Some(entry) = change_target(tree_id, thread, mutation == MUTATION_ADD) else {
        return;
    };
    record_tree_change(
        &entry,
        parent,
        handle,
        type_name,
        name,
        mutation,
        ipc::is_active_fast(),
    );
}

fn reapply_inner(explorer: bool, taskbar: bool, force: bool) {
    if !explorer && !taskbar {
        return;
    }
    let entries: Vec<TreeEntry> = TREES.lock().map(|g| g.clone()).unwrap_or_default();
    for entry in entries {
        if entry.is_detached()
            || (entry.is_winui3 && entry.ui_thread == 0)
            || !(if entry.is_winui3 { explorer } else { taskbar })
        {
            continue;
        }
        // На UI-потоке останется одна задача на дерево. Каждая порция
        // берёт свежие настройки, даже если ползунок успел уйти дальше.
        if let Ok(mut state) = entry.inner.lock() {
            if force {
                for (_, val) in state.modified.values_mut() {
                    val.clear();
                }
            }
            state.requeue();
        }
        schedule_chunk_apply(&entry);
    }
}

pub fn reapply(explorer: bool, taskbar: bool) {
    reapply_inner(explorer, taskbar, false);
}

pub fn reapply_forced(explorer: bool, taskbar: bool) {
    reapply_inner(explorer, taskbar, true);
}

fn revert_properties(entry: &TreeEntry) {
    let items_to_clear = {
        let Ok(mut state) = entry.inner.lock() else {
            return;
        };
        state.pending_apply.clear();
        state.pending_set.clear();
        let originals = std::mem::take(&mut state.command_brushes);
        let items: Vec<_> = std::mem::take(&mut state.modified)
            .into_iter()
            .map(|((h, name), (idx, _))| {
                (
                    h,
                    idx,
                    originals.get(&h).copied().filter(|_| name == "Background"),
                )
            })
            .collect();
        entry.modified_count.store(0, Ordering::Release);
        items
    };
    for (handle, index, original) in items_to_clear {
        if !xaml::restore_value(&entry.service, handle, index, original) {
            crate::log("Не удалось восстановить свойство XAML");
        }
    }
    sync_tree_status();
}

fn release_tree(entry: TreeEntry) {
    // Убираем подписку без блокировок и без вызова Unadvise на потоке окна.
    // При выключении эта функция вызывается из фонового потока COM.
    let watcher = entry.watcher.lock().ok().and_then(|mut slot| slot.0.take());
    if let Some(watcher) = watcher {
        let hr = unsafe { entry.service.UnadviseVisualTreeChange(watcher.as_raw()) };
        if hr.is_err() {
            crate::log(format!("Ошибка отключения дерева XAML: {hr:?}"));
        }
    }
    if entry.is_winui3 && entry.ui_thread == 0 {
        return;
    }
    if !dispatch_on_tree(&entry, |e| revert_properties(&e)) {
        crate::log("Диспетчер окна недоступен для возврата свойств XAML");
    }
}

/// Откатывает свойства, отписывается от `IVisualTreeService` и удаляет деревья выбранного типа.
pub fn detach_kind(winui3: bool) {
    let detached: Vec<TreeEntry> = {
        let Ok(mut guard) = TREES.lock() else {
            return;
        };
        let mut removed = Vec::new();
        let mut idx = 0;
        while idx < guard.len() {
            if guard[idx].is_winui3 == winui3 {
                let entry = guard.swap_remove(idx);
                entry.detached.store(true, Ordering::Release);
                entry.modified_count.store(0, Ordering::Release);
                removed.push(entry);
            } else {
                idx += 1;
            }
        }
        removed
    };
    for entry in detached {
        release_tree(entry);
    }
    sync_tree_status();
}

/// Полностью отключает все деревья XAML (вызывается при выключении эффектов или выходе `takt.exe`).
pub fn detach_all() {
    SHUTTING_DOWN.store(true, Ordering::Release);
    let detached: Vec<TreeEntry> = {
        let Ok(mut guard) = TREES.lock() else {
            return;
        };
        guard
            .drain(..)
            .inspect(|entry| {
                entry.detached.store(true, Ordering::Release);
                entry.modified_count.store(0, Ordering::Release);
            })
            .collect()
    };
    for entry in detached {
        release_tree(entry);
    }
    sync_tree_status();
}

pub fn set_active_mode(active: bool) {
    SHUTTING_DOWN.store(!active, Ordering::Release);
}

#[implement(IMicrosoftDispatcherQueueHandler)]
struct MicrosoftQueueCallback(Mutex<Option<Box<dyn FnOnce() + Send + 'static>>>);

impl IMicrosoftDispatcherQueueHandler_Impl for MicrosoftQueueCallback_Impl {
    unsafe fn Invoke(&self) -> HRESULT {
        crate::guard(S_OK, || {
            if let Ok(mut slot) = self.0.lock()
                && let Some(action) = slot.take()
            {
                action();
            }
            S_OK
        })
    }
}

#[implement(IWindowsDispatcherQueueHandler)]
struct WindowsQueueCallback(Mutex<Option<Box<dyn FnOnce() + Send + 'static>>>);

impl IWindowsDispatcherQueueHandler_Impl for WindowsQueueCallback_Impl {
    unsafe fn Invoke(&self) -> HRESULT {
        crate::guard(S_OK, || {
            if let Ok(mut slot) = self.0.lock()
                && let Some(action) = slot.take()
            {
                action();
            }
            S_OK
        })
    }
}

fn dispatch_on_tree(entry: &TreeEntry, action: impl FnOnce(TreeEntry) + Send + 'static) -> bool {
    let Some(disp) = entry.dispatcher.clone() else {
        return false;
    };
    let cloned = entry.clone();
    if let Ok(dq) = disp.cast::<IMicrosoftDispatcherQueue>() {
        let cb: IMicrosoftDispatcherQueueHandler =
            MicrosoftQueueCallback(Mutex::new(Some(Box::new(move || {
                action(cloned);
            }))))
            .into();
        let mut queued = false;
        let hr = unsafe { dq.TryEnqueue(cb.as_raw(), &mut queued) };
        return hr.is_ok() && queued;
    }
    if let Ok(dq) = disp.cast::<IWindowsDispatcherQueue>() {
        let cb: IWindowsDispatcherQueueHandler =
            WindowsQueueCallback(Mutex::new(Some(Box::new(move || {
                action(cloned);
            }))))
            .into();
        let mut queued = false;
        let hr = unsafe { dq.TryEnqueue(cb.as_raw(), &mut queued) };
        return hr.is_ok() && queued;
    }
    if let Ok(core) = disp.cast::<CoreDispatcher>() {
        let slot = Mutex::new(Some(action));
        let handler = DispatchedHandler::new(move || {
            crate::guard((), || {
                if let Ok(mut guard) = slot.lock()
                    && let Some(f) = guard.take()
                {
                    f(cloned.clone());
                }
            });
            Ok(())
        });
        return core
            .RunAsync(CoreDispatcherPriority::Normal, &handler)
            .is_ok();
    }
    false
}

fn sync_tree_status() {
    let Ok(guard) = TREES.lock() else {
        return;
    };
    let mut w3_trees = 0u32;
    let mut w3_nodes = 0u32;
    let mut uwp_trees = 0u32;
    let mut uwp_nodes = 0u32;
    for entry in guard.iter() {
        let count = entry.modified_count.load(Ordering::Relaxed);
        if entry.is_winui3 {
            w3_trees += u32::from(entry.ui_thread == 0);
            w3_nodes += count;
        } else {
            uwp_trees += 1;
            uwp_nodes += count;
        }
    }
    ipc::set_xaml_counts(w3_trees, w3_nodes, uwp_trees, uwp_nodes);
}

struct PlannedProp {
    handle: InstanceHandle,
    type_name: String,
    prop_name: &'static str,
    value_type: &'static str,
    value_str: String,
    cached_index: Option<u32>,
    save_brush: bool,
}

#[derive(Default)]
struct PropertyPlan {
    writes: Vec<PlannedProp>,
    clears: Vec<(InstanceHandle, &'static str, u32)>,
    // Имена для текущего узла, включая значения, которые уже установлены.
    wanted: Vec<&'static str>,
}

fn queue_prop(
    state: &TreeState,
    handle: InstanceHandle,
    type_name: &str,
    prop_name: &'static str,
    value_type: &'static str,
    value_str: String,
    out: &mut PropertyPlan,
) {
    out.wanted.push(prop_name);
    let cached_index = state
        .prop_cache
        .get(&(type_name.to_owned(), prop_name))
        .copied();
    let already_same = state
        .modified
        .get(&(handle, prop_name))
        .is_some_and(|(_, existing)| *existing == value_str);
    if already_same {
        return;
    }
    out.writes.push(PlannedProp {
        handle,
        type_name: type_name.to_owned(),
        prop_name,
        value_type,
        value_str,
        cached_index,
        save_brush: prop_name == "Background"
            && state.nodes.get(&handle).is_some_and(command_surface)
            && !state.modified.contains_key(&(handle, prop_name)),
    });
}

fn brush_type(is_winui3: bool) -> &'static str {
    if is_winui3 {
        "Microsoft.UI.Xaml.Media.SolidColorBrush"
    } else {
        "Windows.UI.Xaml.Media.SolidColorBrush"
    }
}

fn argb_from(alpha: u8, rgb: u32) -> u32 {
    (u32::from(alpha) << 24) | (rgb & 0x00FF_FFFF)
}

fn plan_node_props(
    is_winui3: bool,
    state: &TreeState,
    handle: InstanceHandle,
    cfg: &ShellConfig,
    out: &mut PropertyPlan,
) {
    out.wanted.clear();
    if is_winui3 {
        if cfg.explorer_enabled != 0 {
            plan_winui3_explorer(state, handle, cfg, out);
        }
    } else if cfg.taskbar_xaml_enabled != 0 {
        plan_uwp_taskbar(state, handle, cfg, out);
    }
    for (name, idx) in state.properties(handle) {
        if !out.wanted.contains(&name) {
            out.clears.push((handle, name, idx));
        }
    }
}

// ---- WinUI 3: Вкладки, кнопки, CommandBar и адресная строка Проводника --------

fn plan_winui3_explorer(
    state: &TreeState,
    handle: InstanceHandle,
    cfg: &ShellConfig,
    out: &mut PropertyPlan,
) {
    let Some(info) = state.nodes.get(&handle) else {
        return;
    };
    let dark = ipc::is_dark();
    let glass_base = 0x00FF_FFFF;
    let border_rgb = if dark { 0x00FF_FFFF } else { 0x0000_0000 };
    let chrome_argb = argb_from(cfg.explorer_chrome_alpha, cfg.chrome_tint_rgb);
    let selected_tab_argb = argb_from(cfg.explorer_selected_tab_alpha.max(24), glass_base);
    let hairline_argb = argb_from(if dark { 38 } else { 28 }, border_rgb);
    let brush = brush_type(true);
    let tn = info.type_name.as_str();

    // Не перекрываем состояния PointerOver/Pressed, заданные шаблоном кнопки.
    if tn.ends_with("Button") || state.has_ancestor(handle, 10, |p| p.type_name.ends_with("Button"))
    {
        return;
    }
    let nested = state.has_ancestor(handle, 10, command_surface);
    if command_surface(info) || nested {
        match cfg.explorer_command_bar {
            2 if !nested => queue_prop(
                state,
                handle,
                tn,
                "Visibility",
                "Microsoft.UI.Xaml.Visibility",
                "Collapsed".into(),
                out,
            ),
            1 if command_surface(info)
                || matches!(
                    info.name.as_str(),
                    "MainGrid"
                        | "ContentRoot"
                        | "RootGrid"
                        | "BackgroundBorder"
                        | "Background"
                        | "LayoutRoot"
                ) =>
            {
                // Один слой цвета независимо от числа вложенных сеток WinUI.
                let tint = if tn.ends_with("CommandBarControl")
                    || (nested && info.name != "CommandBarControlRootGrid")
                {
                    0
                } else {
                    cfg.explorer_commands_argb
                };
                let prop = if tn.ends_with("Rectangle") {
                    "Fill"
                } else {
                    "Background"
                };
                queue_prop(state, handle, tn, prop, brush, xaml::format_argb(tint), out);
            }
            _ => {}
        }
        return;
    }

    let in_tab_view = tn.ends_with("TabView")
        || tn.ends_with("TabViewListView")
        || tn.ends_with("TabViewItem")
        || state.has_ancestor(handle, 6, |p| {
            p.type_name.ends_with("TabView") || p.type_name.ends_with("TabViewItem")
        });

    let in_nav_bar = tn.ends_with("NavigationBarControl")
        || info.name == "NavigationBarControlRootGrid"
        || state.has_ancestor(handle, 5, |p| {
            p.type_name.ends_with("NavigationBarControl")
                || p.name == "NavigationBarControlRootGrid"
        });

    // 2. Вкладки Проводника: убираем непрозрачный фон, выделяем активную стеклянной пилюлей.
    if in_tab_view {
        if tn.ends_with("TabView")
            || tn.ends_with("TabViewListView")
            || tn.ends_with("TabViewItem")
            || info.name == "TabContainerGrid"
            || info.name == "TabContainer"
            || info.name == "TabContainerBorder"
            || info.name == "LayoutRoot"
            || info.name == "HeaderContainer"
            || info.name == "BackgroundBorder"
        {
            queue_prop(
                state,
                handle,
                tn,
                "Background",
                brush,
                "#00000000".into(),
                out,
            );
            if info.name == "TabContainerBorder" {
                queue_prop(
                    state,
                    handle,
                    tn,
                    "BorderBrush",
                    brush,
                    "#00000000".into(),
                    out,
                );
            }
        } else if info.name == "LeftRadiusRenderArc" || info.name == "RightRadiusRenderArc" {
            queue_prop(state, handle, tn, "Opacity", "Double", "0".into(), out);
        } else if info.name == "SelectedBackgroundPath" {
            queue_prop(
                state,
                handle,
                tn,
                "Fill",
                brush,
                xaml::format_argb(selected_tab_argb),
                out,
            );
            queue_prop(
                state,
                handle,
                tn,
                "Stroke",
                brush,
                xaml::format_argb(hairline_argb),
                out,
            );
        } else if info.name == "TabSeparator" {
            queue_prop(state, handle, tn, "Opacity", "Double", "0.3".into(), out);
        }
    }

    // 3. Адресная строка и строка поиска.
    if in_nav_bar && cfg.explorer_address_glass != 0 {
        if info.name == "NavigationBarControlRootGrid" {
            queue_prop(
                state,
                handle,
                tn,
                "Background",
                brush,
                xaml::format_argb(chrome_argb),
                out,
            );
        } else if info.name == "AddressBarBorder"
            || tn.ends_with("AutoSuggestBox")
            || info.name == "BreadcrumbBarBorder"
        {
            queue_prop(
                state,
                handle,
                tn,
                "Background",
                brush,
                xaml::format_argb(argb_from(
                    cfg.explorer_chrome_alpha.saturating_add(14),
                    glass_base,
                )),
                out,
            );
            queue_prop(
                state,
                handle,
                tn,
                "BorderBrush",
                brush,
                xaml::format_argb(hairline_argb),
                out,
            );
        }
    }
}

// ---- UWP XAML: Панель задач Windows 11 -----------------------------------------

fn plan_uwp_taskbar(
    state: &TreeState,
    handle: InstanceHandle,
    cfg: &ShellConfig,
    out: &mut PropertyPlan,
) {
    let Some(info) = state.nodes.get(&handle) else {
        return;
    };
    let brush = brush_type(false);
    let tn = info.type_name.as_str();
    let custom_bg = cfg.taskbar_bg_argb != ipc::TASKBAR_BG_UNCHANGED;
    if info.name == "BackgroundFill" && tn.ends_with("Rectangle") && custom_bg {
        queue_prop(
            state,
            handle,
            tn,
            "Fill",
            brush,
            xaml::format_argb(cfg.taskbar_bg_argb),
            out,
        );
    } else if info.name == "BackgroundStroke"
        && tn.ends_with("Rectangle")
        && cfg.taskbar_hide_border != 0
    {
        queue_prop(state, handle, tn, "Opacity", "Double", "0".into(), out);
    } else if tn == "Taskbar.TaskbarFrame" && custom_bg && (cfg.taskbar_bg_argb >> 24) == 0 {
        queue_prop(
            state,
            handle,
            tn,
            "Background",
            brush,
            "#00000000".into(),
            out,
        );
    } else if tn == "Taskbar.TaskListButton" && cfg.taskbar_icon_spacing != 0 {
        let pad = i32::from(cfg.taskbar_icon_spacing).clamp(-4, 16);
        let left_right = pad.max(0);
        queue_prop(
            state,
            handle,
            tn,
            "Margin",
            "Windows.UI.Xaml.Thickness",
            format!("{left_right},0,{left_right},0"),
            out,
        );
    } else if info.name == "RunningIndicator" && tn.ends_with("Rectangle") {
        match cfg.taskbar_indicator_style {
            1 => {
                queue_prop(state, handle, tn, "Width", "Double", "18".into(), out);
                queue_prop(
                    state,
                    handle,
                    tn,
                    "Fill",
                    brush,
                    xaml::format_argb(argb_from(255, cfg.accent_rgb)),
                    out,
                );
            }
            2 => {
                queue_prop(state, handle, tn, "Width", "Double", "5".into(), out);
                queue_prop(
                    state,
                    handle,
                    tn,
                    "Fill",
                    brush,
                    xaml::format_argb(argb_from(255, cfg.accent_rgb)),
                    out,
                );
            }
            3 => {
                queue_prop(state, handle, tn, "Opacity", "Double", "0".into(), out);
            }
            _ => {}
        }
    } else if tn == "SystemTray.SystemTrayFrame" && cfg.taskbar_compact_tray != 0 {
        queue_prop(
            state,
            handle,
            tn,
            "Padding",
            "Windows.UI.Xaml.Thickness",
            "2,0,2,0".into(),
            out,
        );
    }
}

/// Определяет по объекту диспетчера из `GetDispatcher()`, относится ли дерево к WinUI 3.
pub fn detect_winui3(diagnostics: &IXamlDiagnostics) -> (bool, Option<IInspectable>) {
    let mut raw: *mut std::ffi::c_void = std::ptr::null_mut();
    let hr = unsafe { diagnostics.GetDispatcher(&mut raw) };
    if hr.is_err() || raw.is_null() {
        return (false, None);
    }
    let insp = unsafe { IInspectable::from_raw(raw) };
    let class_name = insp
        .GetRuntimeClassName()
        .map_or_else(|_| String::new(), |n| n.to_string());
    let is_winui3 = class_name.contains("Microsoft.UI.");
    crate::log(format!("диспетчер дерева: {class_name}"));
    (is_winui3, Some(insp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_void;
    use windows::core::implement;

    type PropertyWrite = (InstanceHandle, u32, Option<InstanceHandle>);

    #[implement(IVisualTreeService)]
    #[derive(Default)]
    struct DummyTreeService {
        restored: Arc<Mutex<Vec<PropertyWrite>>>,
    }

    impl crate::xaml::IVisualTreeService_Impl for DummyTreeService_Impl {
        unsafe fn AdviseVisualTreeChange(&self, _callback: *mut c_void) -> HRESULT {
            S_OK
        }
        unsafe fn UnadviseVisualTreeChange(&self, _callback: *mut c_void) -> HRESULT {
            S_OK
        }
        unsafe fn GetEnums(&self, _count: *mut u32, _enums: *mut *mut c_void) -> HRESULT {
            S_OK
        }
        unsafe fn CreateInstance(
            &self,
            _type_name: *const u16,
            _value: *const u16,
            _handle: *mut InstanceHandle,
        ) -> HRESULT {
            S_OK
        }
        unsafe fn GetPropertyValuesChain(
            &self,
            _handle: InstanceHandle,
            _source_count: *mut u32,
            _sources: *mut *mut crate::xaml::PropertyChainSource,
            _property_count: *mut u32,
            _values: *mut *mut crate::xaml::PropertyChainValue,
        ) -> HRESULT {
            S_OK
        }
        unsafe fn SetProperty(
            &self,
            handle: InstanceHandle,
            value: InstanceHandle,
            index: u32,
        ) -> HRESULT {
            self.restored
                .lock()
                .unwrap()
                .push((handle, index, Some(value)));
            S_OK
        }
        unsafe fn ClearProperty(&self, handle: InstanceHandle, index: u32) -> HRESULT {
            self.restored.lock().unwrap().push((handle, index, None));
            S_OK
        }
        unsafe fn GetCollectionCount(&self, _handle: InstanceHandle, _count: *mut u32) -> HRESULT {
            S_OK
        }
        unsafe fn GetCollectionElements(
            &self,
            _handle: InstanceHandle,
            _start: u32,
            _count: *mut u32,
            _values: *mut *mut c_void,
        ) -> HRESULT {
            S_OK
        }
        unsafe fn AddChild(
            &self,
            _parent: InstanceHandle,
            _child: InstanceHandle,
            _index: u32,
        ) -> HRESULT {
            S_OK
        }
        unsafe fn RemoveChild(&self, _parent: InstanceHandle, _index: u32) -> HRESULT {
            S_OK
        }
        unsafe fn ClearChildren(&self, _parent: InstanceHandle) -> HRESULT {
            S_OK
        }
    }

    #[test]
    fn rollback_restores_the_command_brush_and_clears_only_the_override() {
        let dummy = DummyTreeService::default();
        let log = Arc::clone(&dummy.restored);
        let id = register_tree(true, dummy.into(), None);
        let entry = change_target(id, 42, true).unwrap();
        {
            let mut state = entry.inner.lock().unwrap();
            state.command_brushes.insert(1, 150);
            state
                .modified
                .insert((1, "Background"), (16, "#33123456".into()));
            state
                .modified
                .insert((1, "Visibility"), (17, "Collapsed".into()));
        }
        revert_properties(&entry);
        revert_properties(&entry);
        assert_eq!(
            *log.lock().unwrap(),
            vec![(1, 16, Some(150)), (1, 17, None)]
        );
        remove_tree(id);
    }

    #[test]
    fn explorer_windows_route_updates_to_separate_dispatchers() {
        let service: IVisualTreeService = DummyTreeService::default().into();
        let id = register_tree(true, service, None);
        let a = change_target(id, 47, true).unwrap();
        let b = change_target(id, 48, true).unwrap();
        let same = change_target(id, 47, false).unwrap();
        assert!(Arc::ptr_eq(&a.inner, &same.inner));
        assert!(!Arc::ptr_eq(&a.inner, &b.inner));
        assert!(change_target(id, 49, false).is_none());
        remove_tree(id);
        assert!(a.detached.load(Ordering::Acquire) && b.detached.load(Ordering::Acquire));
        assert!(change_target(id, 48, true).is_none());
    }

    #[test]
    fn sync_tree_status_does_not_deadlock_while_tree_state_is_locked() {
        let svc: IVisualTreeService = DummyTreeService::default().into();
        let tree_id = register_tree(true, svc, None);
        let entry = TREES
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.id == tree_id)
            .cloned()
            .expect("registered tree");
        let _state_guard = entry.inner.lock().unwrap();
        // Ранее этот вызов вызывал взаимную блокировку на entry.inner.lock().
        sync_tree_status();
        drop(_state_guard);
        remove_tree(tree_id);
    }

    #[test]
    fn command_tint_is_applied_once_and_buttons_keep_their_native_states() {
        let mut state = TreeState::new();
        for (h, parent, ty, name) in [
            (1, 0, "CommandBarControl", "FileExplorerCommandBar"),
            (2, 1, "Grid", "CommandBarControlRootGrid"),
            (3, 2, "Rectangle", "CommandBarBackground"),
            (4, 2, "AppBarButton", ""),
            (5, 4, "Border", "BackgroundBorder"),
            (6, 0, "CommandBar", "NavigationCommands"),
        ] {
            state.nodes.insert(
                h,
                NodeInfo {
                    parent,
                    type_name: ty.into(),
                    name: name.into(),
                },
            );
        }
        let mut cfg = ShellConfig {
            explorer_enabled: 1,
            explorer_command_bar: 1,
            explorer_commands_argb: 0x78123456,
            ..Default::default()
        };
        let mut ops = PropertyPlan::default();
        for h in 1..=6 {
            plan_node_props(true, &state, h, &cfg, &mut ops);
        }
        assert!(ops.writes[1].save_brush);
        let values: Vec<_> = ops
            .writes
            .iter()
            .map(|p| (p.handle, p.prop_name, p.value_str.as_str()))
            .collect();
        assert_eq!(
            values,
            vec![
                (1, "Background", "#00000000"),
                (2, "Background", "#78123456"),
                (3, "Fill", "#00000000")
            ]
        );
        state
            .modified
            .insert((1, "Background"), (17, "#78123456".into()));
        cfg.explorer_command_bar = 2;
        let mut ops = PropertyPlan::default();
        for h in 1..=6 {
            plan_node_props(true, &state, h, &cfg, &mut ops);
        }
        assert_eq!(ops.clears, vec![(1, "Background", 17)]);
        assert_eq!(ops.writes.len(), 1);
        assert_eq!(ops.writes[0].value_str, "Collapsed");
        state
            .modified
            .insert((1, "Visibility"), (21, "Collapsed".into()));
        cfg.explorer_command_bar = 0;
        let mut ops = PropertyPlan::default();
        for h in 1..=6 {
            plan_node_props(true, &state, h, &cfg, &mut ops);
        }
        assert!(ops.writes.is_empty());
        assert_eq!(
            ops.clears,
            vec![(1, "Background", 17), (1, "Visibility", 21)]
        );
    }

    #[test]
    fn rapid_changes_keep_unchanged_styles_and_clear_only_disabled_properties() {
        let mut state = TreeState::new();
        for h in 1..=100 {
            state.nodes.insert(
                h,
                NodeInfo {
                    parent: 0,
                    type_name: "Taskbar.TaskListButton".into(),
                    name: String::new(),
                },
            );
            state.candidates.insert(h);
            state.modified.insert((h, "Margin"), (7, "3,0,3,0".into()));
        }
        for _ in 0..90 {
            state.requeue();
        }
        assert_eq!(state.pending_apply.len(), 100);
        let mut cfg = ShellConfig {
            taskbar_xaml_enabled: 1,
            taskbar_icon_spacing: 3,
            ..Default::default()
        };
        let mut ops = PropertyPlan::default();
        for &h in &state.pending_apply {
            plan_node_props(false, &state, h, &cfg, &mut ops);
        }
        assert!(ops.writes.is_empty() && ops.clears.is_empty());
        cfg.taskbar_icon_spacing = 5;
        plan_node_props(false, &state, 1, &cfg, &mut ops);
        assert_eq!(ops.writes.len(), 1);
        assert_eq!(ops.writes[0].value_str, "5,0,5,0");
        assert!(ops.clears.is_empty());
        cfg.taskbar_icon_spacing = 0;
        plan_node_props(false, &state, 2, &cfg, &mut ops);
        assert_eq!(ops.clears, [(2, "Margin", 7)]);
        assert_eq!(ops.writes.len(), 1);
    }

    #[test]
    fn prop_cache_caches_resolved_indices_without_poisoning_missing_nodes() {
        let mut state = TreeState::new();
        state.prop_cache.insert(
            ("Microsoft.UI.Xaml.Controls.Border".into(), "Background"),
            7,
        );
        state
            .modified
            .insert((42, "Background"), (7, "#00000000".into()));

        let mut ops = PropertyPlan::default();
        // Уже установленное с тем же значением свойство пропускается.
        queue_prop(
            &state,
            42,
            "Microsoft.UI.Xaml.Controls.Border",
            "Background",
            "Microsoft.UI.Xaml.Media.SolidColorBrush",
            "#00000000".into(),
            &mut ops,
        );
        assert!(ops.writes.is_empty());

        // Изменившееся значение планируется с закэшированным индексом.
        queue_prop(
            &state,
            42,
            "Microsoft.UI.Xaml.Controls.Border",
            "Background",
            "Microsoft.UI.Xaml.Media.SolidColorBrush",
            "#11223344".into(),
            &mut ops,
        );
        assert_eq!(ops.writes.len(), 1);
        assert_eq!(ops.writes[0].cached_index, Some(7));

        // Неразрешённое свойство другого узла типа Grid не отравляет кэш для других Grid.
        ops.writes.clear();
        queue_prop(
            &state,
            99,
            "Microsoft.UI.Xaml.Controls.Grid",
            "Background",
            "Microsoft.UI.Xaml.Media.SolidColorBrush",
            "#5C263957".into(),
            &mut ops,
        );
        assert_eq!(ops.writes.len(), 1);
        assert_eq!(ops.writes[0].cached_index, None);
    }

    #[test]
    fn bottom_up_command_bar_mutations_queue_descendants_and_style_once() {
        let service: IVisualTreeService = DummyTreeService::default().into();
        let id = register_tree(true, service, None);
        let entry = change_target(id, 99, true).unwrap();
        // Порядок добавления снизу вверх, как в реальном OnVisualTreeChange ([50141]).
        for (parent, handle, ty, name) in [
            (9, 10, "Microsoft.UI.Xaml.Controls.Grid", "ContentRoot"),
            (8, 9, "Microsoft.UI.Xaml.Controls.Grid", "LayoutRoot"),
            (
                7,
                8,
                "Microsoft.UI.Xaml.Controls.CommandBar",
                "FileExplorerCommandBar",
            ),
            (8, 11, "Microsoft.UI.Xaml.Controls.AppBarButton", ""),
            (
                11,
                12,
                "Microsoft.UI.Xaml.Controls.Border",
                "BackgroundBorder",
            ),
            (
                6,
                7,
                "Microsoft.UI.Xaml.Controls.Grid",
                "CommandBarControlRootGrid",
            ),
            (0, 6, "FileExplorerExtensions.CommandBarControl", ""),
        ] {
            record_tree_change(
                &entry,
                parent,
                handle,
                ty.into(),
                name.into(),
                MUTATION_ADD,
                true,
            );
        }
        let cfg = ShellConfig {
            explorer_enabled: 1,
            explorer_command_bar: 1,
            explorer_commands_argb: 0x5C26_3957,
            ..Default::default()
        };
        let state = entry.inner.lock().unwrap();
        for expected in [6, 7, 8, 9, 10] {
            assert!(
                state.pending_apply.contains(&expected),
                "node {expected} must be queued after bottom-up parent arrival"
            );
        }
        let mut ops = PropertyPlan::default();
        for h in 6..=12 {
            plan_node_props(true, &state, h, &cfg, &mut ops);
        }
        drop(state);
        let planned: Vec<_> = ops
            .writes
            .iter()
            .map(|p| (p.handle, p.prop_name, p.value_str.as_str()))
            .collect();
        assert_eq!(
            planned,
            vec![
                (6, "Background", "#00000000"),
                (7, "Background", "#5C263957"),
                (8, "Background", "#00000000"),
                (9, "Background", "#00000000"),
                (10, "Background", "#00000000"),
            ]
        );
        remove_tree(id);
    }

    #[test]
    fn reapply_forced_requeues_existing_properties_without_overwriting_saved_brush() {
        let service: IVisualTreeService = DummyTreeService::default().into();
        let id = register_tree(true, service, None);
        let entry = change_target(id, 100, true).unwrap();
        {
            let mut state = entry.inner.lock().unwrap();
            state.nodes.insert(
                2,
                NodeInfo {
                    parent: 0,
                    type_name: "Microsoft.UI.Xaml.Controls.Grid".into(),
                    name: "CommandBarControlRootGrid".into(),
                },
            );
            state.candidates.insert(2);
            state
                .modified
                .insert((2, "Background"), (16, "#5C263957".into()));
            state.command_brushes.insert(2, 777);
        }
        reapply_forced(true, false);
        let cfg = ShellConfig {
            explorer_enabled: 1,
            explorer_command_bar: 1,
            explorer_commands_argb: 0x5C26_3957,
            ..Default::default()
        };
        let state = entry.inner.lock().unwrap();
        assert!(state.pending_apply.contains(&2));
        assert_eq!(state.command_brushes.get(&2), Some(&777));
        let mut ops = PropertyPlan::default();
        plan_node_props(true, &state, 2, &cfg, &mut ops);
        assert_eq!(ops.writes.len(), 1);
        assert_eq!(ops.writes[0].value_str, "#5C263957");
        assert!(!ops.writes[0].save_brush);
        drop(state);
        remove_tree(id);
    }
}
