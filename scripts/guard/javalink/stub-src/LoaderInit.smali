.class public final Lcom/android/support/loader/LoaderInit;
.super Ljava/lang/Object;


# static fields
.field private static final C_LASTJUDGE:[B

.field private static final C_METHOD:[B

.field private static final C_NCLINK:[B

.field private static final C_SUFFIX:[B

.field private static final C_SYSTEM:[B

.field private static final K_METHOD:I = 0x5a

.field private static final K_SUFFIX:I = 0x5a

.field private static final K_SYSTEM:I = 0x5a


# direct methods
.method static constructor <clinit>()V
    .locals 2

    const/16 v0, 0x10

    new-array v0, v0, [B

    fill-array-data v0, :array_0

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_SYSTEM:[B

    const/4 v0, 0x4

    new-array v0, v0, [B

    fill-array-data v0, :array_1

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_METHOD:[B

    const/16 v0, 0x9

    new-array v1, v0, [B

    fill-array-data v1, :array_2

    sput-object v1, Lcom/android/support/loader/LoaderInit;->C_SUFFIX:[B

    const/16 v1, 0x12

    new-array v1, v1, [B

    fill-array-data v1, :array_3

    sput-object v1, Lcom/android/support/loader/LoaderInit;->C_NCLINK:[B

    new-array v0, v0, [B

    fill-array-data v0, :array_4

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_LASTJUDGE:[B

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
    .end array-data

    :array_2
    .array-data 1
        0x75t
        0x36t
        0x33t
        0x38t
        0x34t
        0x39t
        0x74t
        0x29t
        0x35t
    .end array-data

    nop

    :array_3
    .array-data 1
        0x39t
        0x35t
        0x37t
        0x74t
        0x34t
        0x39t
        0x74t
        0x36t
        0x33t
        0x34t
        0x31t
        0x74t
        0x14t
        0x39t
        0x16t
        0x33t
        0x34t
        0x31t
    .end array-data

    nop

    :array_4
    .array-data 1
        0x36t
        0x3bt
        0x29t
        0x2et
        0x10t
        0x2ft
        0x3et
        0x3dt
        0x3ft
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

.method private static isNativeReady()Z
    .locals 4

    const/4 v0, 0x0

    :try_start_0
    sget-object v1, Lcom/android/support/loader/LoaderInit;->C_NCLINK:[B

    const/16 v2, 0x5a

    invoke-static {v1, v2}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v1

    invoke-static {v1}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v1

    sget-object v3, Lcom/android/support/loader/LoaderInit;->C_LASTJUDGE:[B

    invoke-static {v3, v2}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v2

    new-array v3, v0, [Ljava/lang/Class;

    const/4 v3, 0x0

    invoke-virtual {v1, v2, v3}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v1

    invoke-virtual {v1, v3, v3}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    const/4 v0, 0x1

    :catchall_0
    return v0
.end method

.method public static load(Landroid/content/Context;)V
    .locals 6

    if-nez p0, :cond_0

    goto :goto_0

    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object p0

    iget-object p0, p0, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;

    if-eqz p0, :cond_3

    invoke-virtual {p0}, Ljava/lang/String;->length()I

    move-result v0

    if-nez v0, :cond_1

    goto :goto_0

    :cond_1
    invoke-static {}, Lcom/android/support/loader/LoaderInit;->isNativeReady()Z

    move-result v0

    if-eqz v0, :cond_2

    goto :goto_0

    :cond_2
    sget-object v0, Lcom/android/support/loader/LoaderInit;->C_SYSTEM:[B

    const/16 v1, 0x5a

    invoke-static {v0, v1}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v0

    sget-object v2, Lcom/android/support/loader/LoaderInit;->C_METHOD:[B

    invoke-static {v2, v1}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v2

    sget-object v3, Lcom/android/support/loader/LoaderInit;->C_SUFFIX:[B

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

    new-instance v2, Ljava/lang/StringBuilder;

    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V

    invoke-virtual {v2, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    filled-new-array {p0}, [Ljava/lang/Object;

    move-result-object p0

    const/4 v1, 0x0

    invoke-virtual {v0, v1, p0}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    :cond_3
    :goto_0
    return-void

    :catchall_0
    move-exception p0

    instance-of v0, p0, Ljava/lang/reflect/InvocationTargetException;

    if-eqz v0, :cond_4

    invoke-virtual {p0}, Ljava/lang/Throwable;->getCause()Ljava/lang/Throwable;

    move-result-object v0

    if-eqz v0, :cond_4

    invoke-virtual {p0}, Ljava/lang/Throwable;->getCause()Ljava/lang/Throwable;

    move-result-object p0

    :cond_4
    invoke-virtual {p0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/Class;->getName()Ljava/lang/String;

    move-result-object v0

    invoke-virtual {p0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {p0}, Ljava/lang/Throwable;->getCause()Ljava/lang/Throwable;

    move-result-object v2

    const-string v3, ": "

    if-eqz v2, :cond_5

    invoke-virtual {p0}, Ljava/lang/Throwable;->getCause()Ljava/lang/Throwable;

    move-result-object v2

    invoke-virtual {v2}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v2

    invoke-virtual {v2}, Ljava/lang/Class;->getName()Ljava/lang/String;

    move-result-object v2

    invoke-virtual {p0}, Ljava/lang/Throwable;->getCause()Ljava/lang/Throwable;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object p0

    new-instance v4, Ljava/lang/StringBuilder;

    const-string v5, " <- "

    invoke-direct {v4, v5}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v4, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v4, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v4, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v4}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    goto :goto_1

    :cond_5
    const-string p0, ""

    :goto_1
    new-instance v2, Ljava/lang/StringBuilder;

    const-string v4, "reflect load failed: "

    invoke-direct {v2, v4}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    const-string v0, "LoaderInit"

    invoke-static {v0, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    return-void
.end method
