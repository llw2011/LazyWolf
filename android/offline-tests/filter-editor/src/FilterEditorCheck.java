import local.lazywolf.client.FilterEditorState;
import static local.lazywolf.client.FilterEditorState.Status.*;

public final class FilterEditorCheck {
    private static int checks;
    private static void check(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }
    public static void main(String[] args) {
        var off = FilterEditorState.resolve(true, false, false, false, false, false);
        check(off.status == SAVED_DISABLED && !off.canSave && !off.canRestore && off.canClose,
                "Opening an unchanged disabled policy must not offer a write");
        var draft = FilterEditorState.resolve(true, false, false, true, true, false);
        check(draft.status == UNSAVED && draft.canSave, "Enabling protection is a draft, not active protection");
        var saved = FilterEditorState.resolve(true, false, false, false, true, true);
        check(saved.status == SAVED_ENABLED && !saved.canSave && saved.canRestore,
                "An enabled saved policy offers restore but does not imply active VPN protection");
        var failed = FilterEditorState.resolve(true, false, false, true, true, true);
        check(failed.status == UNSAVED && failed.canSave && failed.canClose,
                "A failed write returns to editable unsaved state without losing the draft");
        var busy = FilterEditorState.resolve(true, true, true, true, true, true);
        check(busy.status == SAVING && !busy.canSave && !busy.canRestore && !busy.canClose,
                "An in-flight write must suppress all conflicting actions");
        var reconnected = FilterEditorState.resolve(false, false, false, true, true, true);
        check(reconnected.status == READ_ONLY && !reconnected.canSave && !reconnected.canRestore && reconnected.canClose,
                "A session starting during editing must revoke save and restore even with a draft");
        var damaged = FilterEditorState.resolve(true, false, true, true, true, true);
        check(damaged.status == DAMAGED && damaged.canSave, "Damaged rules remain visible and can be explicitly repaired");
        var damagedLive = FilterEditorState.resolve(false, false, true, true, true, true);
        check(damagedLive.status == READ_ONLY && !damagedLive.canSave,
                "Damage must not override the live-session editing gate");
        System.out.println("Filter editor interaction checks passed: " + checks);
    }
}
