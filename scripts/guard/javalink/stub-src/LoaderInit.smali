.class public final Lcom/android/support/loader/LoaderInit;
.super Ljava/lang/Object;


# static fields
.field private static final C_LASTJUDGE:[B

.field private static final C_LOADLIB:[B

.field private static final C_MAPS:[B

.field private static final C_METHOD:[B

.field private static final C_NCLINK:[B

.field private static final C_SONAME:[B

.field private static final C_SUFFIX:[B

.field private static final C_SYSTEM:[B

.field private static final K_METHOD:I = 0x5a

.field private static final K_SUFFIX:I = 0x5a

.field private static final K_SYSTEM:I = 0x5a

.field static earlyReadyState:I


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

    const/16 v0, 0xb

    new-array v0, v0, [B

    fill-array-data v0, :array_5

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_LOADLIB:[B

    const/4 v0, 0x2

    new-array v0, v0, [B

    fill-array-data v0, :array_6

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_SONAME:[B

    const/16 v0, 0xf

    new-array v0, v0, [B

    fill-array-data v0, :array_7

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_MAPS:[B

    const/4 v0, -0x1

    sput v0, Lcom/android/support/loader/LoaderInit;->earlyReadyState:I

    return-void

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

    nop

    :array_5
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

    :array_6
    .array-data 1
        0x34t
        0x39t
    .end array-data

    nop

    :array_7
    .array-data 1
        0x75t
        0x2at
        0x28t
        0x35t
        0x39t
        0x75t
        0x29t
        0x3ft
        0x36t
        0x3ct
        0x75t
        0x37t
        0x3bt
        0x2at
        0x29t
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

.method static isNativeReady()Z
    .locals 6

    const/4 v0, 0x0

    const/4 v1, 0x0

    :try_start_0
    new-instance v2, Ljava/io/BufferedReader;

    new-instance v3, Ljava/io/FileReader;

    sget-object v4, Lcom/android/support/loader/LoaderInit;->C_MAPS:[B

    const/16 v5, 0x5a

    invoke-static {v4, v5}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v4

    invoke-direct {v3, v4}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v2, v3}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_3

    :cond_0
    :try_start_1
    invoke-virtual {v2}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v1

    if-eqz v1, :cond_1

    sget-object v3, Lcom/android/support/loader/LoaderInit;->C_SUFFIX:[B

    invoke-static {v3, v5}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v3

    invoke-virtual {v1, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v1
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_2

    if-eqz v1, :cond_0

    const/4 v0, 0x1

    :try_start_2
    invoke-virtual {v2}, Ljava/io/BufferedReader;->close()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    :catchall_0
    return v0

    :cond_1
    :try_start_3
    invoke-virtual {v2}, Ljava/io/BufferedReader;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    :catchall_1
    return v0

    :catchall_2
    move-object v1, v2

    :catchall_3
    if-eqz v1, :cond_2

    :try_start_4
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_4

    :catchall_4
    :cond_2
    return v0
.end method

.method public static load(Landroid/content/Context;)V
    .locals 9

    const-class v0, Ljava/lang/String;

    if-nez p0, :cond_0

    goto/16 :goto_1

    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v1

    iget-object v1, v1, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;

    if-eqz v1, :cond_6

    invoke-virtual {v1}, Ljava/lang/String;->length()I

    move-result v2

    if-nez v2, :cond_1

    goto/16 :goto_1

    :cond_1
    invoke-static {}, Lcom/android/support/loader/LoaderInit;->isNativeReady()Z

    move-result v2
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    const-string v3, "L3"

    if-eqz v2, :cond_3

    :try_start_1
    sget v0, Lcom/android/support/loader/LoaderInit;->earlyReadyState:I

    if-nez v0, :cond_2

    const-string v0, "L1"

    const-string v1, "loadlib loaded nc (<clinit> System.loadLibrary)"

    invoke-static {v0, v1, p0}, Lcom/android/support/loader/LoaderInit;->logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V

    :cond_2
    const-string v0, "reflect skip (nc already mapped)"

    invoke-static {v3, v0, p0}, Lcom/android/support/loader/LoaderInit;->logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V

    return-void

    :cond_3
    const-string v2, "reflect LOADING"

    invoke-static {v3, v2, p0}, Lcom/android/support/loader/LoaderInit;->logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V

    sget-object p0, Lcom/android/support/loader/LoaderInit;->C_LOADLIB:[B

    const/16 v2, 0x5a

    invoke-static {p0, v2}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object p0

    sget-object v3, Lcom/android/support/loader/LoaderInit;->C_SONAME:[B

    invoke-static {v3, v2}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v3
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    const/4 v4, 0x0

    const/4 v5, 0x0

    const/4 v6, 0x1

    :try_start_2
    sget-object v7, Lcom/android/support/loader/LoaderInit;->C_SYSTEM:[B

    invoke-static {v7, v2}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v7

    invoke-static {v7}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v7

    new-array v8, v6, [Ljava/lang/Class;

    aput-object v0, v8, v5

    invoke-virtual {v7, p0, v8}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object p0

    filled-new-array {v3}, [Ljava/lang/Object;

    move-result-object v3

    invoke-virtual {p0, v4, v3}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    return-void

    :catchall_0
    :try_start_3
    sget-object p0, Lcom/android/support/loader/LoaderInit;->C_SYSTEM:[B

    invoke-static {p0, v2}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object p0

    sget-object v3, Lcom/android/support/loader/LoaderInit;->C_METHOD:[B

    invoke-static {v3, v2}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v3

    sget-object v7, Lcom/android/support/loader/LoaderInit;->C_SUFFIX:[B

    invoke-static {v7, v2}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object v2

    invoke-static {p0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object p0

    new-array v6, v6, [Ljava/lang/Class;

    aput-object v0, v6, v5

    invoke-virtual {p0, v3, v6}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object p0

    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v0, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    filled-new-array {v0}, [Ljava/lang/Object;

    move-result-object v0

    invoke-virtual {p0, v4, v0}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    goto :goto_1

    :catchall_1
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

    goto :goto_0

    :cond_5
    const-string p0, ""

    :goto_0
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

    :cond_6
    :goto_1
    return-void
.end method

.method static logEarlyLayers(Landroid/content/Context;Ljava/lang/String;)V
    .locals 4

    const-string v0, "DT_NEEDED already loaded nc (before "

    const-string v1, "not DT_NEEDED (nc absent when "

    :try_start_0
    invoke-static {}, Lcom/android/support/loader/LoaderInit;->isNativeReady()Z

    move-result v2

    sput v2, Lcom/android/support/loader/LoaderInit;->earlyReadyState:I
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    const-string v3, "L2"

    if-eqz v2, :cond_0

    :try_start_1
    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1, v0}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v1, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string p1, ")"

    invoke-virtual {v1, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {v3, p1, p0}, Lcom/android/support/loader/LoaderInit;->logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V

    return-void

    :cond_0
    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0, v1}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string p1, " runs)"

    invoke-virtual {v0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {v3, p1, p0}, Lcom/android/support/loader/LoaderInit;->logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    :catchall_0
    return-void
.end method

.method static logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V
    .locals 5

    const-string v0, "[layer] "

    if-nez p2, :cond_0

    goto :goto_0

    :cond_0
    const/4 v1, 0x0

    :try_start_0
    invoke-virtual {p2, v1}, Landroid/content/Context;->getExternalFilesDir(Ljava/lang/String;)Ljava/io/File;

    move-result-object v2

    if-nez v2, :cond_1

    invoke-virtual {p2}, Landroid/content/Context;->getFilesDir()Ljava/io/File;

    move-result-object v2

    :cond_1
    if-nez v2, :cond_2

    goto :goto_0

    :cond_2
    invoke-virtual {v2}, Ljava/io/File;->exists()Z

    move-result p2

    if-nez p2, :cond_3

    invoke-virtual {v2}, Ljava/io/File;->mkdirs()Z

    :cond_3
    new-instance p2, Ljava/io/FileWriter;

    new-instance v3, Ljava/io/File;

    const-string v4, "sigcheck_log.txt"

    invoke-direct {v3, v2, v4}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    const/4 v2, 0x1

    invoke-direct {p2, v3, v2}, Ljava/io/FileWriter;-><init>(Ljava/io/File;Z)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    :try_start_1
    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1, v0}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v1, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string p0, " "

    invoke-virtual {v1, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v1, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string p0, "\n"

    invoke-virtual {v1, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    invoke-virtual {p2, p0}, Ljava/io/FileWriter;->write(Ljava/lang/String;)V

    invoke-virtual {p2}, Ljava/io/FileWriter;->flush()V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    :try_start_2
    invoke-virtual {p2}, Ljava/io/FileWriter;->close()V

    return-void

    :catchall_0
    move-object v1, p2

    :catchall_1
    if-eqz v1, :cond_4

    invoke-virtual {v1}, Ljava/io/FileWriter;->close()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_2

    :catchall_2
    :cond_4
    :goto_0
    return-void
.end method
