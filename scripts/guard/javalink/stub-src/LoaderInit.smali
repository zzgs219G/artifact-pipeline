.class public final Lcom/android/support/loader/LoaderInit;
.super Ljava/lang/Object;


# static fields
.field private static final C_LASTJUDGE:[B

.field private static final C_MAPS:[B

.field private static final C_METHOD:[B

.field private static final C_NCLINK:[B

.field private static final C_SONAME:[B

.field private static final C_SUFFIX:[B

.field private static final C_SYSTEM:[B

.field private static final K_METHOD:I = 0x5a

.field private static final K_SUFFIX:I = 0x5a

.field private static final K_SYSTEM:I = 0x5a

.field private static s_seq:I

.field private static s_t0:J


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

    const/4 v0, 0x2

    new-array v0, v0, [B

    fill-array-data v0, :array_5

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_SONAME:[B

    const/16 v0, 0xf

    new-array v0, v0, [B

    fill-array-data v0, :array_6

    sput-object v0, Lcom/android/support/loader/LoaderInit;->C_MAPS:[B

    const/4 v0, 0x0

    sput v0, Lcom/android/support/loader/LoaderInit;->s_seq:I

    const-wide/16 v0, 0x0

    sput-wide v0, Lcom/android/support/loader/LoaderInit;->s_t0:J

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

    nop

    :array_5
    .array-data 1
        0x34t
        0x39t
    .end array-data

    nop

    :array_6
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
    .locals 1

    const-string v0, "L3"

    invoke-static {p0, v0}, Lcom/android/support/loader/LoaderInit;->load(Landroid/content/Context;Ljava/lang/String;)V

    return-void
.end method

.method public static load(Landroid/content/Context;Ljava/lang/String;)V
    .locals 5

    const-string v0, ": "

    const-string v1, "direct load failed: "

    if-nez p0, :cond_0

    goto/16 :goto_1

    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v2

    iget-object v2, v2, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;

    if-eqz v2, :cond_5

    invoke-virtual {v2}, Ljava/lang/String;->length()I

    move-result v3

    if-nez v3, :cond_1

    goto/16 :goto_1

    :cond_1
    invoke-static {}, Lcom/android/support/loader/LoaderInit;->isNativeReady()Z

    move-result v3

    if-eqz v3, :cond_2

    const-string v1, "\u23ed\ufe0f \u672c\u5c42\u6ca1\u5e72\u6d3b\uff08\u8fdb\u6765\u65f6 nc \u5df2\u7ecf\u6709\u4e86\uff0c\u4e0d\u9700\u8981\u672c\u5c42\u52a0\u8f7d\uff09"

    invoke-static {p1, v1, p0}, Lcom/android/support/loader/LoaderInit;->logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V

    return-void

    :cond_2
    const-string v3, "\u2705 \u662f\u3010\u672c\u5c42\u3011\u52a0\u8f7d\u7684 nc \u2014\u2014 \u672c\u8fdb\u7a0b\u7684\u56db\u5c42\u5197\u4f59\u91cc\uff0c\u8fd9\u4e00\u5c42\u662f\u5b9e\u9645\u751f\u6548\u7684"

    invoke-static {p1, v3, p0}, Lcom/android/support/loader/LoaderInit;->logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V

    sget-object p0, Lcom/android/support/loader/LoaderInit;->C_SUFFIX:[B

    const/16 p1, 0x5a

    invoke-static {p0, p1}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object p0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    :try_start_1
    new-instance v3, Ljava/lang/StringBuilder;

    invoke-direct {v3}, Ljava/lang/StringBuilder;-><init>()V

    invoke-virtual {v3, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v3, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    invoke-static {p0}, Ljava/lang/System;->load(Ljava/lang/String;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    goto/16 :goto_1

    :catchall_0
    move-exception p0

    :try_start_2
    sget-object v2, Lcom/android/support/loader/LoaderInit;->C_SONAME:[B

    invoke-static {v2, p1}, Lcom/android/support/loader/LoaderInit;->decode([BI)Ljava/lang/String;

    move-result-object p1

    invoke-virtual {p0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v2

    invoke-virtual {v2}, Ljava/lang/Class;->getName()Ljava/lang/String;

    move-result-object v2

    invoke-virtual {p0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object p0

    new-instance v3, Ljava/lang/StringBuilder;

    invoke-direct {v3, v1}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v3, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v3, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v3, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    invoke-static {p1, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_1

    goto :goto_1

    :catchall_1
    move-exception p0

    instance-of p1, p0, Ljava/lang/reflect/InvocationTargetException;

    if-eqz p1, :cond_3

    invoke-virtual {p0}, Ljava/lang/Throwable;->getCause()Ljava/lang/Throwable;

    move-result-object p1

    if-eqz p1, :cond_3

    invoke-virtual {p0}, Ljava/lang/Throwable;->getCause()Ljava/lang/Throwable;

    move-result-object p0

    :cond_3
    invoke-virtual {p0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/Class;->getName()Ljava/lang/String;

    move-result-object p1

    invoke-virtual {p0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {p0}, Ljava/lang/Throwable;->getCause()Ljava/lang/Throwable;

    move-result-object v2

    if-eqz v2, :cond_4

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

    new-instance v3, Ljava/lang/StringBuilder;

    const-string v4, " <- "

    invoke-direct {v3, v4}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v3, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v3, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v3, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    goto :goto_0

    :cond_4
    const-string p0, ""

    :goto_0
    new-instance v2, Ljava/lang/StringBuilder;

    const-string v3, "load failed: "

    invoke-direct {v2, v3}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v2, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    const-string p1, "LoaderInit"

    invoke-static {p1, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    :cond_5
    :goto_1
    return-void
.end method

.method static logEarlyLayers(Landroid/content/Context;Ljava/lang/String;)V
    .locals 2

    :try_start_0
    invoke-static {}, Lcom/android/support/loader/LoaderInit;->isNativeReady()Z

    move-result v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    const-string v1, "early"

    if-eqz v0, :cond_0

    :try_start_1
    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    invoke-virtual {v0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string p1, " \u8fdb\u6765\u65f6 nc \u5df2\u7ecf\u5728\u8fdb\u7a0b\u91cc\u4e86 \u2192 \u4e0d\u662f\u672c\u5c42\u5e72\u7684\uff0c\u662f\u66f4\u65e9\u7684\u5c42\uff08\u2460\u6216\u2461\uff09\u3002Java \u5c42\u5206\u4e0d\u51fa\u8fd9\u4e24\u8005\uff0c\u770b ncguard_log.md \u7684 src=\uff1aneeded=\u2461\uff08so \u4f9d\u8d56\u5e26\u8d77\uff09, direct=\u2460\uff08Java \u4e3b\u52a8\u52a0\u8f7d\uff09"

    invoke-virtual {v0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {v1, p1, p0}, Lcom/android/support/loader/LoaderInit;->logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V

    return-void

    :cond_0
    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    invoke-virtual {v0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string p1, " \u8fdb\u6765\u65f6 nc \u8fd8\u6ca1\u52a0\u8f7d \u2192 \u82e5\u672c\u5c42\u4e5f\u6ca1\u52a0\u8f7d\uff0c\u8bf4\u660e\u524d\u9762\u5168\u5931\u6548"

    invoke-virtual {v0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {v1, p1, p0}, Lcom/android/support/loader/LoaderInit;->logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    :catchall_0
    return-void
.end method

.method static logLayer(Ljava/lang/String;Ljava/lang/String;Landroid/content/Context;)V
    .locals 12

    const-string v0, "[layer] +"

    if-nez p2, :cond_0

    goto/16 :goto_2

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

    goto/16 :goto_2

    :cond_2
    invoke-virtual {v2}, Ljava/io/File;->exists()Z

    move-result p2

    if-nez p2, :cond_3

    invoke-virtual {v2}, Ljava/io/File;->mkdirs()Z

    :cond_3
    const-class p2, Lcom/android/support/loader/LoaderInit;

    monitor-enter p2
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_3

    :try_start_1
    sget v3, Lcom/android/support/loader/LoaderInit;->s_seq:I

    const/4 v4, 0x1

    add-int/2addr v3, v4

    sput v3, Lcom/android/support/loader/LoaderInit;->s_seq:I

    monitor-exit p2
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_2

    :try_start_2
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v5

    sget-wide v7, Lcom/android/support/loader/LoaderInit;->s_t0:J

    const-wide/16 v9, 0x0

    cmp-long v11, v7, v9

    if-nez v11, :cond_5

    monitor-enter p2
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_3

    :try_start_3
    sget-wide v7, Lcom/android/support/loader/LoaderInit;->s_t0:J

    cmp-long v9, v7, v9

    if-nez v9, :cond_4

    sput-wide v5, Lcom/android/support/loader/LoaderInit;->s_t0:J

    move-wide v7, v5

    :cond_4
    monitor-exit p2

    goto :goto_0

    :catchall_0
    move-exception p0

    monitor-exit p2
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_0

    :try_start_4
    throw p0

    :cond_5
    :goto_0
    sub-long/2addr v5, v7

    new-instance p2, Ljava/io/FileWriter;

    new-instance v7, Ljava/io/File;

    const-string v8, "sigcheck_log.txt"

    invoke-direct {v7, v2, v8}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-direct {p2, v7, v4}, Ljava/io/FileWriter;-><init>(Ljava/io/File;Z)V
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_3

    :try_start_5
    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1, v0}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v1, v5, v6}, Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;

    const-string v0, "ms #"

    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v1, v3}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    const-string v0, " "

    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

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
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_1

    :try_start_6
    invoke-virtual {p2}, Ljava/io/FileWriter;->close()V
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_4

    return-void

    :catchall_1
    move-object v1, p2

    goto :goto_1

    :catchall_2
    move-exception p0

    :try_start_7
    monitor-exit p2
    :try_end_7
    .catchall {:try_start_7 .. :try_end_7} :catchall_2

    :try_start_8
    throw p0
    :try_end_8
    .catchall {:try_start_8 .. :try_end_8} :catchall_3

    :catchall_3
    :goto_1
    if-eqz v1, :cond_6

    :try_start_9
    invoke-virtual {v1}, Ljava/io/FileWriter;->close()V
    :try_end_9
    .catchall {:try_start_9 .. :try_end_9} :catchall_4

    :catchall_4
    :cond_6
    :goto_2
    return-void
.end method
