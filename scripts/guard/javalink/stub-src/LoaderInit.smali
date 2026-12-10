.class public final Lcom/android/support/loader/LoaderInit;
.super Ljava/lang/Object;


# static fields
.field private static final C_METHOD:[B

.field private static final C_SONAME:[B

.field private static final C_SYSTEM:[B

.field private static final K_METHOD:I = 0x5a

.field private static final K_SONAME:I = 0x5a

.field private static final K_SYSTEM:I = 0x5a


# direct methods
.method static constructor <clinit>()V
    .locals 1

    const/16 v0, 0x10

    new-array v0, v0, [B

    fill-array-data v0, :array_0

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_SYSTEM:[B

    const/16 v0, 0xb

    new-array v0, v0, [B

    fill-array-data v0, :array_1

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_METHOD:[B

    const/4 v0, 0x2

    new-array v0, v0, [B

    fill-array-data v0, :array_2

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_SONAME:[B

    return-void

    nop

    :array_0
    .array-data 1
        0x30t
        0x3bt
        0x2ct
        0x3bt
        0x74t
        0x36t
        0x3bt
        0x34t
        0x3dt
        0x74t
        0x9t
        0x23t
        0x29t
        0x2et
        0x3ft
        0x37t
    .end array-data

    :array_1
    .array-data 1
        0x36t
        0x35t
        0x3bt
        0x3et
        0x16t
        0x33t
        0x38t
        0x28t
        0x3bt
        0x28t
        0x23t
    .end array-data

    :array_2
    .array-data 1
        0x34t
        0x39t
    .end array-data
.end method

.method private constructor <init>()V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method

.method private static decode([BI)Ljava/lang/String;
    .locals 3

    array-length v0, p0

    new-array v0, v0, [C

    const/4 v1, 0x0

    :goto_0
    array-length v2, p0

    if-ge v1, v2, :cond_0

    aget-byte v2, p0, v1

    xor-int/2addr v2, p1

    int-to-char v2, v2

    aput-char v2, v0, v1

    add-int/lit8 v1, v1, 0x1

    goto :goto_0

    :cond_0
    new-instance p0, Ljava/lang/String;

    invoke-direct {p0, v0}, Ljava/lang/String;-><init>([C)V

    return-object p0
.end method

.method public static load()V
    .locals 6

    :try_start_0
    sget-object v0, Lcom/android/support/loader/LoaderInit;->C_SYSTEM:[B

    const/16 v1, 0x5a

    invoke-static {v0, v1}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v0

    sget-object v2, Lcom/android/support/loader/LoaderInit;->C_METHOD:[B

    invoke-static {v2, v1}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v2

    sget-object v3, Lcom/android/support/loader/LoaderInit;->C_SONAME:[B

    invoke-static {v3, v1}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v1

    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v0

    const/4 v3, 0x1

    new-array v3, v3, [Ljava/lang/Class;

    const-class v4, Ljava/lang/String;

    const/4 v5, 0x0

    aput-object v4, v3, v5

    invoke-virtual {v0, v2, v3}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    filled-new-array {v1}, [Ljava/lang/Object;

    move-result-object v1

    const/4 v2, 0x0

    invoke-virtual {v0, v2, v1}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    return-void

    :catchall_0
    move-exception v0

    invoke-virtual {v0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v1

    invoke-virtual {v1}, Ljava/lang/Class;->getName()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {v0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object v0

    new-instance v2, Ljava/lang/StringBuilder;

    const-string v3, "reflect load failed: "

    invoke-direct {v2, v3}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string v1, ": "

    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    const-string v1, "LoaderInit"

    invoke-static {v1, v0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    return-void
.end method
