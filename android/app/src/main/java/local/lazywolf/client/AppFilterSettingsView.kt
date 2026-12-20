package local.lazywolf.client

import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.res.ColorStateList
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ProgressBar
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.Spinner
import android.widget.AdapterView
import local.lazywolf.client.filter.AppFilterMode
import local.lazywolf.client.filter.AppFilterSettings
import local.lazywolf.client.filter.AppFilterStore
import local.lazywolf.client.filter.FilterAppGroup
import local.lazywolf.client.filter.FilterUndo
import local.lazywolf.client.filter.PrivacyBlockHits
import local.lazywolf.client.filter.PrivacyBlockStatus
import local.lazywolf.client.filter.PrivacyCatalog
import local.lazywolf.client.filter.PrivacyDomains
import local.lazywolf.client.storage.ProfileEditGate
import java.util.concurrent.Executors
import kotlin.math.roundToInt

internal class AppFilterEditor(
    private val activity: Activity, private val gate: ProfileEditGate, private val canEdit: () -> Boolean
) {
    private val store = AppFilterStore(activity)
    private val executor = Executors.newSingleThreadExecutor { Thread(it, "lazywolf-app-filter") }
    private val main = Handler(Looper.getMainLooper())
    private var dialog: AlertDialog? = null
    private var content: AppFilterSettingsView? = null
    private var saving = false
    private var undo: FilterUndo? = null

    fun show() {
        if (dialog != null || saving) return
        if (Build.VERSION.SDK_INT < 29) {
            Toast.makeText(activity, R.string.filter_requires_android10, Toast.LENGTH_LONG).show()
            return
        }
        val frame = FrameLayout(activity)
        frame.addView(ProgressBar(activity), FrameLayout.LayoutParams(-2, -2, Gravity.CENTER))
        val shown = AlertDialog.Builder(activity).setTitle(R.string.app_filter)
            .setView(frame).setNegativeButton(R.string.cancel, null).setPositiveButton(R.string.save_settings, null)
            .setNeutralButton(R.string.filter_restore, null).create()
        dialog = shown
        shown.setOnDismissListener { if (dialog === shown) { dialog = null; content = null } }
        shown.show()
        shown.setCanceledOnTouchOutside(false)
        shown.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener { requestClose(shown) }
        shown.setOnKeyListener { _, key, event ->
            if (key == KeyEvent.KEYCODE_BACK && event.action == KeyEvent.ACTION_UP) {
                requestClose(shown); true
            } else key == KeyEvent.KEYCODE_BACK
        }
        shown.getButton(AlertDialog.BUTTON_NEUTRAL).apply {
            visibility = View.GONE
            setOnClickListener { confirmRestore(shown) }
        }
        shown.getButton(AlertDialog.BUTTON_POSITIVE).apply {
            isEnabled = false
            setOnClickListener { save(shown) }
        }
        executor.execute {
            val settings = store.read()
            val groups = try { store.installedApps() } catch (_: Exception) { null }
            val catalog = PrivacyCatalog.load(activity)
            val previous = store.undoFor(settings)
            main.post {
                if (dialog !== shown) return@post
                if (groups == null) {
                    frame.removeAllViews()
                    frame.addView(TextView(activity).apply {
                        setText(R.string.filter_load_failed)
                        val inset = (resources.displayMetrics.density * 24).roundToInt()
                        setPadding(inset, inset, inset, inset)
                    })
                    shown.getButton(AlertDialog.BUTTON_POSITIVE).apply {
                        setText(R.string.retry)
                        isEnabled = true
                        setOnClickListener { close(); show() }
                    }
                } else {
                    val panel = AppFilterSettingsView(activity, settings, groups, catalog, ::updateButtons)
                    content = panel
                    undo = previous
                    shown.getButton(AlertDialog.BUTTON_NEUTRAL).visibility = if (previous == null) View.GONE else View.VISIBLE
                    frame.removeAllViews()
                    frame.addView(panel)
                    update()
                }
            }
        }
    }

    fun update() {
        val panel = content ?: return
        val editable = canEdit() && !saving
        panel.updateEditable(editable, saving)
        updateButtons()
    }

    private fun updateButtons() {
        val panel = content ?: return
        val state = panel.editorState(undo != null)
        dialog?.getButton(AlertDialog.BUTTON_POSITIVE)?.apply {
            isEnabled = state.canSave
            setText(if (saving) R.string.filter_saving else R.string.save_settings)
        }
        dialog?.getButton(AlertDialog.BUTTON_NEUTRAL)?.isEnabled = state.canRestore
        dialog?.getButton(AlertDialog.BUTTON_NEGATIVE)?.isEnabled = state.canClose
    }

    private fun requestClose(shown: AlertDialog) {
        if (dialog !== shown || saving) return
        if (content?.hasChanges() != true) { close(); return }
        AlertDialog.Builder(activity).setTitle(R.string.filter_discard_title)
            .setMessage(R.string.filter_discard_message)
            .setNegativeButton(R.string.filter_keep_editing, null)
            .setPositiveButton(R.string.filter_discard) { _, _ -> if (dialog === shown && !saving) close() }.show()
    }

    private fun save(shown: AlertDialog) {
        val panel = content ?: return
        if (dialog !== shown || saving) return
        val next = try { panel.value() } catch (_: IllegalArgumentException) { panel.showMessage(R.string.filter_domains_invalid); return }
        if (next == panel.original) { panel.showMessage(R.string.filter_no_changes); updateButtons(); return }
        if (!canEdit() || !gate.beginFilterSave()) {
            panel.showMessage(R.string.filter_save_busy)
            return
        }
        saving = true
        update()
        executor.execute {
            val ok = try { store.save(panel.original, next); true } catch (_: Exception) { false }
            main.post { finishWrite(shown, panel, ok, R.string.filter_saved, R.string.filter_save_failed) }
        }
    }

    private fun confirmRestore(shown: AlertDialog) {
        val panel = content ?: return
        val previous = undo ?: return
        if (!canEdit() || saving) { panel.showMessage(R.string.filter_save_busy); return }
        AlertDialog.Builder(activity).setTitle(R.string.filter_restore)
            .setMessage(R.string.filter_restore_confirm).setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.filter_restore) { _, _ ->
                if (dialog !== shown || saving) return@setPositiveButton
                if (!canEdit() || !gate.beginFilterSave()) {
                    panel.showMessage(R.string.filter_save_busy)
                    return@setPositiveButton
                }
                saving = true
                update()
                executor.execute {
                    val ok = try { store.restore(panel.original, previous.token); true } catch (_: Exception) { false }
                    main.post { finishWrite(shown, panel, ok, R.string.filter_restored, R.string.filter_restore_failed) }
                }
            }.show()
    }

    private fun finishWrite(shown: AlertDialog, panel: AppFilterSettingsView, stored: Boolean, success: Int, failure: Int) {
        val finish: (Boolean) -> Unit = { applied ->
            // Release even if the Activity was replaced while the VPN was applying the rules.
            gate.endFilterSave()
            saving = false
            if (dialog === shown) {
                update()
                if (stored) {
                    close()
                    Toast.makeText(activity, if (applied) success else R.string.filter_saved_reconnect, Toast.LENGTH_LONG).show()
                } else panel.showMessage(failure)
            }
        }
        if (stored) gate.applySavedFilter(finish) else finish(false)
    }

    fun close() { dialog?.dismiss(); undo = null }
    fun destroy() { close(); executor.shutdown() }
}

// This dialog content is built only after the settings and installed apps have been loaded.
@SuppressLint("ViewConstructor")
internal class AppFilterSettingsView(
    context: Context, val original: AppFilterSettings, private val groups: List<FilterAppGroup>,
    private val catalog: PrivacyCatalog = PrivacyCatalog.load(context),
    private val onEdited: () -> Unit = {}
) : FrameLayout(context) {
    private val allow = original.allow.toMutableSet()
    private val block = original.block.toMutableSet()
    private val privacyBlock = original.privacyBlock.toMutableSet()
    private var mode = original.mode
    private var editable = true
    private var saving = false
    private val list = ListView(context)
    private val toggle = Switch(context)
    private val policy = Button(context)
    private val search = EditText(context)
    private val scope = Spinner(context)
    private var scopeIndex = 0
    private val scopeHint = TextView(context)
    private val status = TextView(context)
    private val ruleSummary = TextView(context)
    private val inventoryHint = TextView(context)
    private val advanced = Button(context)
    private val domains = EditText(context)
    private val domainsHint = TextView(context)
    private var advancedOpen = false
    private val heading = TextView(context)
    private val selectionHint = TextView(context)
    private val message = TextView(context)
    private val rows = Rows()
    private var activeDetails: AlertDialog? = null
    private var visible = emptyList<FilterAppGroup>()
    private val suggestionsByUid = groups.associate { it.uid to catalog.suggestion(it.packages, resources.configuration.locales[0]) }

    private fun appName(group: FilterAppGroup): String = group.labels.firstOrNull { it.isNotBlank() && it !in group.packages }
        ?: suggestionsByUid.getValue(group.uid)?.name
        ?: context.getString(R.string.filter_background_app)

    init {
        id = R.id.filter_settings
        val header = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            isFocusableInTouchMode = true
            setPadding(dp(16), 0, dp(16), dp(4))
        }
        toggle.id = R.id.filter_enabled
        toggle.textSize = 17f
        toggle.setText(R.string.filter_enable)
        toggle.minHeight = dp(48)
        toggle.isChecked = original.enabled
        header.addView(toggle, LinearLayout.LayoutParams(-1, -2))
        status.id = R.id.filter_status
        status.textSize = 13f
        status.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        header.addView(status)
        ruleSummary.id = R.id.filter_rule_summary
        ruleSummary.textSize = 13f
        ruleSummary.setTextColor(context.getColor(R.color.muted))
        ruleSummary.setPadding(0, dp(4), 0, dp(4))
        header.addView(ruleSummary)
        scopeHint.textSize = 13f
        scopeHint.setTextColor(context.getColor(R.color.muted))
        header.addView(scopeHint)
        message.textSize = 14f
        message.setTextColor(context.getColor(R.color.error))
        message.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        header.addView(message)
        policy.id = R.id.filter_policy
        policy.isAllCaps = false
        policy.minHeight = dp(48)
        policy.textSize = 15f
        policy.setTextColor(context.getColor(R.color.accent))
        policy.backgroundTintList = ColorStateList.valueOf(context.getColor(R.color.accent_soft))
        policy.stateListAnimator = null
        policy.setPadding(dp(16), dp(8), dp(16), dp(8))
        policy.setOnClickListener {
            if (!editable) return@setOnClickListener
            AlertDialog.Builder(context).setTitle(R.string.filter_public_policy)
                .setSingleChoiceItems(arrayOf(context.getString(R.string.filter_default_allow), context.getString(R.string.filter_default_block)),
                    if (mode == AppFilterMode.ALLOW_BY_DEFAULT) 0 else 1) { shown, index ->
                    if (editable) {
                        mode = if (index == 0) AppFilterMode.ALLOW_BY_DEFAULT else AppFilterMode.BLOCK_BY_DEFAULT
                        changed()
                    }
                    shown.dismiss()
                }.setNegativeButton(R.string.cancel, null).show()
        }
        header.addView(policy, LinearLayout.LayoutParams(-1, -2))
        scope.id = R.id.filter_scope
        scope.adapter = ArrayAdapter(context, android.R.layout.simple_spinner_item,
            arrayOf(context.getString(R.string.filter_common), context.getString(R.string.filter_all), context.getString(R.string.filter_suggestions)))
            .also { it.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
        scope.contentDescription = context.getString(R.string.filter_list_scope)
        header.addView(scope, LinearLayout.LayoutParams(-1, dp(48)))
        inventoryHint.id = R.id.filter_inventory_limited
        inventoryHint.textSize = 13f
        inventoryHint.setTextColor(context.getColor(R.color.muted))
        inventoryHint.setText(R.string.filter_inventory_limited)
        header.addView(inventoryHint)
        heading.isAccessibilityHeading = true
        heading.textSize = 16f
        heading.setPadding(0, dp(8), 0, dp(4))
        header.addView(heading)
        search.id = R.id.filter_search
        search.isSingleLine = true
        search.setHint(R.string.filter_search)
        search.isSaveEnabled = false
        search.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        header.addView(search)
        advanced.setText(R.string.filter_domains_advanced)
        advanced.id = R.id.filter_domains_advanced
        advanced.isAllCaps = false
        advanced.minHeight = dp(48)
        advanced.textSize = 15f
        advanced.setTextColor(context.getColor(R.color.accent))
        advanced.backgroundTintList = ColorStateList.valueOf(context.getColor(R.color.accent_soft))
        advanced.stateListAnimator = null
        advanced.setPadding(dp(16), dp(8), dp(16), dp(8))
        advanced.setOnClickListener { advancedOpen = !advancedOpen; refresh() }
        header.addView(advanced, LinearLayout.LayoutParams(-1, -2))
        domains.setText(original.blockedDomains.sorted().joinToString("\n"))
        domains.id = R.id.filter_domains
        domains.inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE or android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        domains.setHorizontallyScrolling(false)
        domains.minLines = 2
        domains.maxLines = 5
        domains.isSaveEnabled = false
        domains.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        domains.setHint(R.string.filter_domains_hint)
        header.addView(domains, LinearLayout.LayoutParams(-1, -2))
        domainsHint.textSize = 13f
        domainsHint.setTextColor(context.getColor(R.color.accent))
        domainsHint.isFocusable = true
        domainsHint.accessibilityDelegate = object : View.AccessibilityDelegate() {
            override fun onInitializeAccessibilityNodeInfo(host: View, info: android.view.accessibility.AccessibilityNodeInfo) {
                super.onInitializeAccessibilityNodeInfo(host, info)
                info.className = Button::class.java.name
            }
        }
        domainsHint.setText(R.string.filter_domains_help)
        domainsHint.minHeight = dp(48)
        domainsHint.gravity = Gravity.CENTER_VERTICAL
        domainsHint.setOnClickListener {
            AlertDialog.Builder(context).setTitle(R.string.filter_domains_advanced)
                .setMessage(R.string.filter_domains_scope).setPositiveButton(android.R.string.ok, null).show()
        }
        header.addView(domainsHint)
        selectionHint.textSize = 14f
        selectionHint.setTextColor(context.getColor(R.color.muted))
        selectionHint.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        header.addView(selectionHint)
        list.addHeaderView(header, null, false)
        list.adapter = rows
        list.itemsCanFocus = true
        // Bound the list inside the dialog; the header scrolls along with the apps on smaller screens.
        addView(list, LayoutParams(-1, -2))
        toggle.setOnCheckedChangeListener { _, _ -> changed() }
        scope.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onNothingSelected(parent: AdapterView<*>?) = Unit
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) { scopeIndex = position; refresh() }
        }
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun afterTextChanged(s: Editable?) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = refresh()
        })
        domains.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = changed()
            override fun afterTextChanged(s: Editable?) = Unit
        })
        updateEditable(true, false)
    }

    fun value(): AppFilterSettings {
        val entries = domains.text.toString().lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.map(PrivacyDomains::canonical).toList()
        require(entries.size <= 1024 && entries.distinct().size == entries.size)
        return AppFilterSettings(toggle.isChecked, mode, allow.toSet(), block.toSet(), privacyBlock = privacyBlock.toSet(), blockedDomains = entries.toSet())
    }

    fun showMessage(id: Int) {
        if (id == R.string.filter_domains_invalid) {
            advancedOpen = true
            refresh()
            domains.error = context.getString(id)
            domains.requestFocus()
        }
        message.setText(id)
        message.visibility = VISIBLE
    }

    fun hasChanges(): Boolean = try { value() != original } catch (_: IllegalArgumentException) { true }

    fun editorState(hasPrevious: Boolean = false): FilterEditorState = FilterEditorState.resolve(
        editable, saving, original.damaged, hasChanges(), toggle.isChecked, hasPrevious)

    private fun changed() {
        domains.error = null
        message.visibility = GONE
        refresh()
        onEdited()
    }

    fun updateEditable(enabled: Boolean, saving: Boolean) {
        editable = enabled
        this.saving = saving
        toggle.isEnabled = editable
        policy.isEnabled = editable
        domains.isEnabled = editable
        if (original.damaged) showMessage(R.string.filter_damaged) else message.visibility = GONE
        refresh()
    }

    private fun refresh() {
        val enabled = toggle.isChecked
        val suggestions = scopeIndex == 2
        val state = editorState()
        status.setText(when (state.status) {
            FilterEditorState.Status.SAVING -> R.string.filter_saving
            FilterEditorState.Status.READ_ONLY -> R.string.settings_disconnect_first
            FilterEditorState.Status.DAMAGED -> R.string.filter_repair_required
            FilterEditorState.Status.UNSAVED -> R.string.filter_unsaved
            FilterEditorState.Status.SAVED_ENABLED -> R.string.filter_saved_enabled
            else -> R.string.filter_saved_disabled
        })
        status.setTextColor(context.getColor(if (state.status == FilterEditorState.Status.UNSAVED) R.color.accent else R.color.muted))
        val domainCount = domains.text.toString().lineSequence().count { it.isNotBlank() }
        ruleSummary.text = context.getString(R.string.filter_rule_summary, privacyBlock.size, domainCount)
        scope.visibility = if (enabled) VISIBLE else GONE
        // Keep the existing default policy visible even on the suggestions page.
        // Otherwise a fresh "restrict by default" policy could appear to block only suggestions.
        policy.visibility = if (enabled) VISIBLE else GONE
        policy.setText(if (mode == AppFilterMode.ALLOW_BY_DEFAULT) R.string.filter_policy_allow else R.string.filter_policy_block)
        heading.visibility = if (suggestions) GONE else scope.visibility
        search.visibility = scope.visibility
        scopeHint.visibility = scope.visibility
        scopeHint.setText(if (suggestions) R.string.filter_privacy_scope else R.string.filter_public_scope)
        inventoryHint.visibility = if (enabled && groups.any { it.inventoryLimited }) VISIBLE else GONE
        heading.setText(if (mode == AppFilterMode.BLOCK_BY_DEFAULT) R.string.filter_allow_list else R.string.filter_block_list)
        advanced.visibility = if (enabled || advancedOpen) VISIBLE else GONE
        advanced.text = context.getString(if (advancedOpen) R.string.filter_domains_hide else R.string.filter_domains_show, domainCount)
        advanced.contentDescription = advanced.text
        domains.visibility = if (advancedOpen) VISIBLE else GONE
        domainsHint.visibility = domains.visibility
        val query = search.text.toString().trim()
        visible = if (!enabled) emptyList() else groups.filter { group ->
            (scopeIndex != 0 || group.launchable) &&
                (!suggestions || suggestionsByUid.getValue(group.uid) != null || group.packages.any(privacyBlock::contains)) &&
                (group.labels.any { it.contains(query, true) } || group.packages.any { it.contains(query, true) } || appName(group).contains(query, true))
        }
        val height = if (enabled || advancedOpen) minOf(dp(500), (resources.displayMetrics.heightPixels * 0.54f).roundToInt()) else -2
        if (list.layoutParams.height != height) list.layoutParams = (list.layoutParams as LayoutParams).also { it.height = height }
        updateSelectionHint(query)
        rows.notifyDataSetChanged()
    }

    private fun updateSelectionHint(query: String) {
        val hint = when {
            !toggle.isChecked -> null
            scopeIndex == 2 && !catalog.available -> R.string.filter_catalog_unavailable
            scopeIndex == 2 && visible.isEmpty() && query.isEmpty() -> R.string.filter_no_suggestions
            visible.isEmpty() -> R.string.filter_no_apps
            scopeIndex != 2 && mode == AppFilterMode.BLOCK_BY_DEFAULT && groups.none { group -> group.packages.any(allow::contains) } -> R.string.filter_none_allowed
            else -> null
        }
        selectionHint.visibility = if (hint == null) GONE else VISIBLE
        if (hint != null) selectionHint.setText(hint)
    }

    private inner class Rows : BaseAdapter() {
        override fun getCount() = visible.size
        override fun getItem(position: Int) = visible[position]
        override fun getItemId(position: Int) = getItem(position).uid.toLong()
        override fun hasStableIds() = true
        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val row = convertView as? LinearLayout ?: LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                addView(CheckBox(context).apply {
                minHeight = dp(48)
                setPadding(dp(8), dp(4), dp(16), dp(4))
                }, LinearLayout.LayoutParams(0, -2, 1f))
                addView(Button(context).apply {
                    setText(R.string.filter_details)
                    isAllCaps = false
                    setSingleLine(true)
                    textSize = 14f
                    minWidth = dp(72)
                    minHeight = dp(48)
                    setTextColor(context.getColor(R.color.accent))
                    backgroundTintList = ColorStateList.valueOf(context.getColor(R.color.accent_soft))
                    stateListAnimator = null
                    setPadding(dp(8), dp(4), dp(8), dp(4))
                }, LinearLayout.LayoutParams(-2, -2))
            }
            val box = row.getChildAt(0) as CheckBox
            val info = row.getChildAt(1) as Button
            val group = getItem(position)
            val selected = if (scopeIndex == 2) privacyBlock else if (mode == AppFilterMode.BLOCK_BY_DEFAULT) allow else block
            box.setOnCheckedChangeListener(null)
            val name = appName(group)
            box.text = if (group.packages.size == 1) name else
                resources.getQuantityString(R.plurals.filter_shared_group, group.packages.size,
                    name, group.packages.size)
            if (group.system) box.append(" · " + context.getString(R.string.filter_system))
            val privacySelected = group.packages.any(privacyBlock::contains)
            if (scopeIndex != 2 && privacySelected) box.append(" · " + context.getString(R.string.filter_privacy_active))
            if (scopeIndex == 2 && group.protectedGroup && !privacySelected) box.append(" · " + context.getString(R.string.filter_review_only))
            box.isChecked = group.packages.any(selected::contains)
            // A newly protected group may still have an older explicit restriction.
            // Always let the user remove it; never offer a new suggestion for it.
            box.isEnabled = editable && (if (scopeIndex == 2) !group.protectedGroup || group.packages.any(privacyBlock::contains)
                else group.complete && group.uid != Process.myUid())
            info.contentDescription = context.getString(R.string.filter_details_for, name)
            info.setOnClickListener { details(group) }
            box.setOnCheckedChangeListener { _, checked ->
                fun applyChoice() {
                    if (!editable) return
                    if (checked) selected.addAll(group.packages) else selected.removeAll(group.packages)
                    changed()
                }
                if (group.packages.size > 1 || group.protectedGroup) {
                    box.setOnCheckedChangeListener(null)
                    box.isChecked = group.packages.any(selected::contains)
                    AlertDialog.Builder(context).setTitle(R.string.filter_group_confirm)
                        .setMessage(groupEffect(group))
                        .setNegativeButton(R.string.cancel) { _, _ -> notifyDataSetChanged() }
                        .setPositiveButton(android.R.string.ok) { _, _ -> applyChoice() }.show()
                } else applyChoice()
            }
            return row
        }
    }

    private fun groupEffect(group: FilterAppGroup): String {
        val names = group.labels.filter { it.isNotBlank() && it !in group.packages }
        return if (names.size == group.packages.size) context.getString(R.string.filter_group_effect, names.joinToString("\n"))
        else resources.getQuantityString(R.plurals.filter_group_effect_count, group.packages.size, group.packages.size)
    }

    internal fun restrictionSummary(group: FilterAppGroup, hits: PrivacyBlockStatus = PrivacyBlockStatus.INACTIVE): String {
        val shared = group.packages.size > 1
        val status = if (!group.complete || group.inventoryLimited) null else when (hits) {
            PrivacyBlockStatus.WAITING -> if (shared) R.string.filter_group_waiting else R.string.filter_app_waiting
            PrivacyBlockStatus.BLOCKED -> if (shared) R.string.filter_group_blocked else R.string.filter_app_blocked
            PrivacyBlockStatus.INACTIVE -> null
        }
        val notes = mutableListOf<String>()
        if (status != null) notes += context.getString(status)
        notes += context.getString(R.string.filter_privacy_scope)
        val suggestion = suggestionsByUid.getValue(group.uid)
        if (suggestion != null) notes += suggestion.impacts
        else notes += context.getString(R.string.filter_privacy_no_record)
        if (shared) notes += groupEffect(group)
        if (group.protectedGroup) notes += context.getString(R.string.filter_protected_group)
        return notes.joinToString("\n\n")
    }

    private fun details(group: FilterAppGroup) {
        activeDetails?.dismiss()
        var hits = PrivacyBlockHits.status(group.uid, group.packages)
        val name = appName(group)
        val details = AlertDialog.Builder(context).setTitle(name).setMessage(restrictionSummary(group, hits))
            .setNegativeButton(android.R.string.ok, null)
        if (group.packages.size > 1 || groups.any { it.uid != group.uid && appName(it) == name }) {
            details.setNeutralButton(R.string.filter_app_identifiers) { _, _ ->
                AlertDialog.Builder(context).setTitle(R.string.filter_app_identifiers)
                    .setMessage(group.packages.sorted().joinToString("\n")).setPositiveButton(android.R.string.ok, null).show()
            }
        }
        val restricted = group.packages.any(privacyBlock::contains)
        if (editable && toggle.isChecked && (!group.protectedGroup || restricted)) {
            details.setPositiveButton(if (restricted) R.string.filter_privacy_release else R.string.filter_privacy_restrict) { _, _ ->
                fun applyChoice() {
                    if (!editable || !toggle.isChecked) return
                    if (restricted) privacyBlock.removeAll(group.packages) else privacyBlock.addAll(group.packages)
                    changed()
                    Toast.makeText(context, R.string.filter_unsaved, Toast.LENGTH_SHORT).show()
                }
                if (group.packages.size > 1) AlertDialog.Builder(context).setTitle(R.string.filter_group_confirm)
                    .setMessage(groupEffect(group))
                    .setNegativeButton(R.string.cancel, null).setPositiveButton(android.R.string.ok) { _, _ -> applyChoice() }.show()
                else applyChoice()
            }
        }
        val shown = details.show()
        activeDetails = shown
        val main = Handler(Looper.getMainLooper())
        val refresh = Runnable {
            if (activeDetails !== shown || !shown.isShowing) return@Runnable
            val current = PrivacyBlockHits.status(group.uid, group.packages)
            if (current != hits) {
                hits = current
                shown.setMessage(restrictionSummary(group, hits))
            }
        }
        val unsubscribe = PrivacyBlockHits.observe { main.post(refresh) }
        shown.setOnDismissListener {
            unsubscribe()
            main.removeCallbacks(refresh)
            if (activeDetails === shown) activeDetails = null
        }
        refresh.run()
    }

    override fun onDetachedFromWindow() {
        activeDetails?.dismiss()
        super.onDetachedFromWindow()
    }
    private fun dp(value: Int) = (resources.displayMetrics.density * value).roundToInt()
}
