package com.nc.javahook;

/**
 * LSPlant 回调对象：目标方法被调用时由 LSPlant 调 {@link #callback_method(Object[])}。
 *
 * 我们故意 **不调原方法**，直接返回预设值：
 *   - 返回 null（void 方法）→ 原方法被完全拦截跳过，例如 Dialog.show() 弹窗不出现；
 *   - 返回 false/0 等 → 原方法被替换成固定返回值，例如 isVip() 恒 false。
 *
 * 如需“调原方法后改返回值”，可扩展本类保存 LSPlant 返回的 backup Method，
 * 在 callback 里反射调用 backup 后再改结果。
 */
public final class MethodHooker {
    private final String tag;
    private final Object returnValue;

    public MethodHooker(String tag, Object returnValue) {
        this.tag = tag;
        this.returnValue = returnValue;
    }

    /** LSPlant 要求回调签名严格为 public Object callback_method(Object[] args)。 */
    public Object callback_method(Object[] args) {
        return returnValue;
    }

    public String getTag() {
        return tag;
    }
}
