package local.lazywolf.client;

/** Presentation state only. It deliberately never infers whether a VPN is protecting traffic. */
public final class FilterEditorState {
    public enum Status { SAVING, READ_ONLY, DAMAGED, UNSAVED, SAVED_ENABLED, SAVED_DISABLED }
    public final Status status;
    public final boolean canSave;
    public final boolean canRestore;
    public final boolean canClose;

    private FilterEditorState(Status status, boolean canSave, boolean canRestore, boolean canClose) {
        this.status = status;
        this.canSave = canSave;
        this.canRestore = canRestore;
        this.canClose = canClose;
    }

    public static FilterEditorState resolve(boolean editable, boolean saving, boolean damaged,
            boolean changed, boolean enabled, boolean hasPrevious) {
        Status status = saving ? Status.SAVING : !editable ? Status.READ_ONLY :
                damaged ? Status.DAMAGED : changed ? Status.UNSAVED :
                enabled ? Status.SAVED_ENABLED : Status.SAVED_DISABLED;
        return new FilterEditorState(status, editable && !saving && changed,
                editable && !saving && hasPrevious, !saving);
    }
}
