.class public final Lcom/nc/uncheck/SigFix;
.super Ljava/lang/Object;

# annotations
.annotation system Ldalvik/annotation/MemberClasses;
    value = {
        Lcom/nc/uncheck/SigFix$CountingOutputStream;
    }
.end annotation

# static fields
.field private static CERT_B64:Ljava/lang/String; = null

.field private static final CONFIG_ASSET:Ljava/lang/String; = "nc_sigfix/sigfix.json"

.field private static final NATIVE_LIB:Ljava/lang/String; = "usign"

.field private static final ORIGIN_ASSET:Ljava/lang/String; = "nc_sigfix/origin.apk"

.field private static final ORIGIN_FILE:Ljava/lang/String; = "sigfix-origin.apk"

.field private static final ORIGIN_MANIFEST_ASSET:Ljava/lang/String; = "nc_sigfix/origin_manifest.bin"

.field private static final ORIGIN_MANIFEST_MARK:Ljava/lang/String; = "sigfix-origin.m0"

.field private static final PAYLOAD_ASSET:Ljava/lang/String; = "nc_sigfix/payload.dex"

.field private static final PAYLOAD_CLASS:Ljava/lang/String; = "com.nc.uncheck.SigFixImpl"

.field private static final PAYLOAD_DEX:Ljava/lang/String; = "sigfix-payload.dex"

.field private static final TAG:Ljava/lang/String; = "SigFix"

.field private static sAppCtx:Landroid/content/Context; = null

.field private static volatile sDone:Z = false

.field private static sFakeSig:[Landroid/content/pm/Signature; = null

.field private static sHookLevel:I = 0x6

.field private static volatile sNativeDone:Z = false

.field private static sOriginalApp:Ljava/lang/String; = ""

.field private static volatile sPayloadImpl:Ljava/lang/Class;
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "Ljava/lang/Class<",
            "*>;"
        }
    .end annotation
.end field

# direct methods
.method static constructor <clinit>()V
    .locals 0

    return-void
.end method

.method private constructor <init>()V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method

.method private static alignOriginMetadata(Ljava/lang/String;Ljava/io/File;)V
    .locals 22

    move-object/from16 v0, p1

    const-string v1, "SigFix"

    :try_start_0
    new-instance v2, Ljava/io/File;

    move-object/from16 v3, p0

    invoke-direct {v2, v3}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    invoke-virtual {v2}, Ljava/io/File;->length()J

    move-result-wide v3

    invoke-virtual {v2}, Ljava/io/File;->lastModified()J

    move-result-wide v5

    invoke-virtual {v0}, Ljava/io/File;->length()J

    move-result-wide v7

    cmp-long v2, v3, v7

    if-lez v2, :cond_4

    sub-long v11, v3, v7

    const-wide/32 v13, 0xea60

    cmp-long v2, v11, v13

    if-gtz v2, :cond_4

    new-instance v2, Ljava/io/RandomAccessFile;

    const-string v13, "rw"

    invoke-direct {v2, v0, v13}, Ljava/io/RandomAccessFile;-><init>(Ljava/io/File;Ljava/lang/String;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    const-wide/32 v13, 0x10015

    :try_start_1
    invoke-static {v7, v8, v13, v14}, Ljava/lang/Math;->min(JJ)J

    move-result-wide v13

    long-to-int v14, v13

    new-array v13, v14, [B

    const-wide/16 v15, 0x0

    int-to-long v9, v14

    sub-long v9, v7, v9

    invoke-virtual {v2, v9, v10}, Ljava/io/RandomAccessFile;->seek(J)V

    invoke-virtual {v2, v13}, Ljava/io/RandomAccessFile;->readFully([B)V

    add-int/lit8 v17, v14, -0x16

    :goto_0
    if-ltz v17, :cond_1

    move-wide/from16 v18, v15

    aget-byte v15, v13, v17

    move-wide/from16 v20, v9

    const/16 v9, 0x50

    if-ne v15, v9, :cond_0

    add-int/lit8 v9, v17, 0x1

    aget-byte v9, v13, v9

    const/16 v10, 0x4b

    if-ne v9, v10, :cond_0

    add-int/lit8 v9, v17, 0x2

    aget-byte v9, v13, v9

    const/4 v10, 0x5

    if-ne v9, v10, :cond_0

    add-int/lit8 v9, v17, 0x3

    aget-byte v9, v13, v9

    const/4 v10, 0x6

    if-ne v9, v10, :cond_0

    move/from16 v9, v17

    goto :goto_1

    :cond_0
    add-int/lit8 v17, v17, -0x1

    move-wide/from16 v15, v18

    move-wide/from16 v9, v20

    goto :goto_0

    :cond_1
    move-wide/from16 v20, v9

    move-wide/from16 v18, v15

    const/16 v17, -0x1

    const/4 v9, -0x1

    :goto_1
    if-ltz v9, :cond_3

    add-int/lit8 v10, v9, 0x14

    aget-byte v10, v13, v10

    and-int/lit16 v10, v10, 0xff

    add-int/lit8 v15, v9, 0x15

    aget-byte v13, v13, v15

    and-int/lit16 v13, v13, 0xff

    shl-int/lit8 v13, v13, 0x8

    or-int/2addr v10, v13

    add-int/lit8 v13, v9, 0x16

    add-int/2addr v13, v10

    if-ne v13, v14, :cond_3

    long-to-int v13, v11

    add-int/2addr v10, v13

    const v13, 0xffff

    if-gt v10, v13, :cond_3

    int-to-long v13, v9

    add-long v13, v20, v13

    const-wide/16 v15, 0x14

    add-long/2addr v13, v15

    invoke-virtual {v2, v13, v14}, Ljava/io/RandomAccessFile;->seek(J)V

    and-int/lit16 v9, v10, 0xff

    invoke-virtual {v2, v9}, Ljava/io/RandomAccessFile;->write(I)V

    ushr-int/lit8 v9, v10, 0x8

    and-int/lit16 v9, v9, 0xff

    invoke-virtual {v2, v9}, Ljava/io/RandomAccessFile;->write(I)V

    invoke-virtual {v2, v7, v8}, Ljava/io/RandomAccessFile;->seek(J)V

    const-wide/16 v7, 0x2000

    invoke-static {v11, v12, v7, v8}, Ljava/lang/Math;->min(JJ)J

    move-result-wide v7

    long-to-int v8, v7

    new-array v7, v8, [B

    move-wide v9, v11

    :goto_2
    cmp-long v13, v9, v18

    if-lez v13, :cond_2

    int-to-long v13, v8

    invoke-static {v9, v10, v13, v14}, Ljava/lang/Math;->min(JJ)J

    move-result-wide v13

    long-to-int v14, v13

    const/4 v13, 0x0

    invoke-virtual {v2, v7, v13, v14}, Ljava/io/RandomAccessFile;->write([BII)V

    int-to-long v13, v14

    sub-long/2addr v9, v13

    goto :goto_2

    :cond_2
    new-instance v7, Ljava/lang/StringBuilder;

    invoke-direct {v7}, Ljava/lang/StringBuilder;-><init>()V

    const-string v8, "origin \u5df2\u8865\u9f50\u5230 base \u5927\u5c0f: "

    invoke-virtual {v7, v8}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v7

    invoke-virtual {v7, v3, v4}, Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;

    move-result-object v3

    const-string v4, " (+"

    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v3

    invoke-virtual {v3, v11, v12}, Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;

    move-result-object v3

    const-string v4, "B comment)"

    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v3

    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v3

    invoke-static {v1, v3}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    :cond_3
    :try_start_2
    invoke-virtual {v2}, Ljava/io/RandomAccessFile;->close()V

    goto :goto_3

    :catchall_0
    move-exception v0

    invoke-virtual {v2}, Ljava/io/RandomAccessFile;->close()V

    throw v0

    :cond_4
    const-wide/16 v18, 0x0

    :goto_3
    cmp-long v2, v5, v18

    if-lez v2, :cond_5

    invoke-virtual {v0, v5, v6}, Ljava/io/File;->setLastModified(J)Z
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_1

    :cond_5
    return-void

    :catchall_1
    move-exception v0

    const-string v2, "\u5bf9\u9f50 origin \u5143\u6570\u636e\u5931\u8d25\uff08\u4e0d\u5f71\u54cd\u529f\u80fd\uff09"

    invoke-static {v1, v2, v0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    return-void
.end method

.method private static alignOriginMetadataAtomic(Ljava/lang/String;Ljava/io/File;)V
    .locals 7

    :try_start_0
    new-instance v0, Ljava/io/File;

    invoke-direct {v0, p0}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    invoke-virtual {v0}, Ljava/io/File;->length()J

    move-result-wide v1

    invoke-virtual {v0}, Ljava/io/File;->lastModified()J

    move-result-wide v3

    invoke-virtual {p1}, Ljava/io/File;->length()J

    move-result-wide v5

    cmp-long v0, v1, v5

    if-lez v0, :cond_1

    sub-long/2addr v1, v5

    const-wide/32 v5, 0xea60

    cmp-long v0, v1, v5

    if-gtz v0, :cond_1

    invoke-virtual {p1}, Ljava/io/File;->getParentFile()Ljava/io/File;

    move-result-object v0

    invoke-static {p1, v0}, Lcom/nc/uncheck/SigFixAtomic;->copyToTemp(Ljava/io/File;Ljava/io/File;)Ljava/io/File;

    move-result-object v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    :try_start_1
    invoke-static {p0, v0}, Lcom/nc/uncheck/SigFix;->alignOriginMetadata(Ljava/lang/String;Ljava/io/File;)V

    invoke-static {v0, p1}, Lcom/nc/uncheck/SigFix;->atomicReplace(Ljava/io/File;Ljava/io/File;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    return-void

    :catchall_0
    move-exception p0

    if-eqz v0, :cond_0

    :try_start_2
    invoke-virtual {v0}, Ljava/io/File;->exists()Z

    move-result p1

    if-eqz p1, :cond_0

    invoke-virtual {v0}, Ljava/io/File;->delete()Z

    :cond_0
    throw p0

    :cond_1
    const-wide/16 v0, 0x0

    cmp-long p0, v3, v0

    if-lez p0, :cond_2

    invoke-virtual {p1, v3, v4}, Ljava/io/File;->setLastModified(J)Z
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_1

    :cond_2
    return-void

    :catchall_1
    move-exception p0

    const-string p1, "SigFix"

    const-string v0, "\u5bf9\u9f50 origin \u5143\u6570\u636e\uff08\u539f\u5b50\uff09\u5931\u8d25\uff08\u4e0d\u5f71\u54cd\u529f\u80fd\uff09"

    invoke-static {p1, v0, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    return-void
.end method

.method private static assetSize(Landroid/content/Context;Ljava/lang/String;)J
    .locals 2
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;

    move-result-object p0

    invoke-virtual {p0, p1}, Landroid/content/res/AssetManager;->openFd(Ljava/lang/String;)Landroid/content/res/AssetFileDescriptor;

    move-result-object p0

    :try_start_0
    invoke-virtual {p0}, Landroid/content/res/AssetFileDescriptor;->getLength()J

    move-result-wide v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    invoke-virtual {p0}, Landroid/content/res/AssetFileDescriptor;->close()V

    return-wide v0

    :catchall_0
    move-exception p1

    invoke-virtual {p0}, Landroid/content/res/AssetFileDescriptor;->close()V

    throw p1
.end method

.method private static atomicReplace(Ljava/io/File;Ljava/io/File;)V
    .locals 0
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/io/IOException;
        }
    .end annotation

    invoke-static {p0, p1}, Lcom/nc/uncheck/SigFixAtomic;->atomicReplace(Ljava/io/File;Ljava/io/File;)V

    return-void
.end method

.method private static boot(Landroid/content/Context;)Z
    .locals 12
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    const-string v0, "nc_sigfix/payload.dex"

    const-string v1, "payload \u7c7b\u5df2\u52a0\u8f7d\uff08BootClassLoader \u57df\uff09: "

    invoke-static {p0}, Lcom/nc/uncheck/SigFix;->installNativeRedirect(Landroid/content/Context;)Z

    move-result v2

    const-string v3, "SigFix"

    const/4 v4, 0x0

    if-nez v2, :cond_0

    const-string p0, "native \u91cd\u5b9a\u5411\u672a\u751f\u6548\uff08\u4e0d\u7ee7\u7eed\u88c5 Java\uff0c\u907f\u514d PM \u4e0e\u6587\u4ef6\u8bfb\u53d6\u8de8\u6e90\u4e0d\u4e00\u81f4\uff09"

    invoke-static {v3, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I

    return v4

    :cond_0
    new-instance v2, Ljava/io/File;

    invoke-virtual {p0}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;

    move-result-object v5

    const-string v6, "sigfix-payload.dex"

    invoke-direct {v2, v5, v6}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    :try_start_0
    invoke-static {p0, v0}, Lcom/nc/uncheck/SigFix;->assetSize(Landroid/content/Context;Ljava/lang/String;)J

    move-result-wide v5

    invoke-virtual {v2}, Ljava/io/File;->isFile()Z

    move-result v7

    if-eqz v7, :cond_1

    invoke-virtual {v2}, Ljava/io/File;->length()J

    move-result-wide v7
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    cmp-long v9, v7, v5

    if-nez v9, :cond_1

    const-wide/16 v7, 0x0

    cmp-long v9, v5, v7

    if-lez v9, :cond_1

    :try_start_1
    const-string v0, "payload dex \u5df2\u5b58\u5728\u4e14\u5927\u5c0f\u4e00\u81f4\uff0c\u8df3\u8fc7\u6295\u653e"

    invoke-static {v3, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    goto :goto_0

    :catchall_0
    :cond_1
    invoke-static {p0, v0, v2}, Lcom/nc/uncheck/SigFix;->extractAsset(Landroid/content/Context;Ljava/lang/String;Ljava/io/File;)V

    new-instance v0, Ljava/lang/StringBuilder;

    const-string v5, "payload dex \u5df2\u6295\u653e: "

    invoke-direct {v0, v5}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v2}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v5

    invoke-virtual {v0, v5}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v5, " ("

    invoke-virtual {v0, v5}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v2}, Ljava/io/File;->length()J

    move-result-wide v5

    invoke-virtual {v0, v5, v6}, Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v5, " B)"

    invoke-virtual {v0, v5}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    invoke-static {v3, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    :catchall_1
    :goto_0
    :try_start_2
    const-string v0, "dalvik.system.DexFile"

    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v0

    const/4 v5, 0x1

    new-array v6, v5, [Ljava/lang/Class;

    const-class v7, Ljava/lang/String;

    aput-object v7, v6, v4

    invoke-virtual {v0, v6}, Ljava/lang/Class;->getDeclaredConstructor([Ljava/lang/Class;)Ljava/lang/reflect/Constructor;

    move-result-object v6

    invoke-virtual {v6, v5}, Ljava/lang/reflect/Constructor;->setAccessible(Z)V

    invoke-virtual {v2}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v8

    new-array v9, v5, [Ljava/lang/Object;

    aput-object v8, v9, v4

    invoke-virtual {v6, v9}, Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v6

    const-string v8, "DexFile(String) \u6784\u9020\u6210\u529f"

    invoke-static {v3, v8}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    const-string v8, "loadClass"

    const/4 v9, 0x2

    new-array v10, v9, [Ljava/lang/Class;

    aput-object v7, v10, v4

    const-class v11, Ljava/lang/ClassLoader;

    aput-object v11, v10, v5

    invoke-virtual {v0, v8, v10}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    invoke-virtual {v0, v5}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    new-array v8, v9, [Ljava/lang/Object;

    const-string v10, "com.nc.uncheck.SigFixImpl"

    aput-object v10, v8, v4

    const/4 v10, 0x0

    aput-object v10, v8, v5

    invoke-virtual {v0, v6, v8}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v0

    check-cast v0, Ljava/lang/Class;

    if-eqz v0, :cond_2

    sput-object v0, Lcom/nc/uncheck/SigFix;->sPayloadImpl:Ljava/lang/Class;

    new-instance v6, Ljava/lang/StringBuilder;

    invoke-direct {v6, v1}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v0}, Ljava/lang/Class;->getName()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {v6, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v1

    invoke-static {v3, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_3

    :try_start_3
    const-string v1, "setPayloadPath"

    new-array v6, v5, [Ljava/lang/Class;

    aput-object v7, v6, v4

    invoke-virtual {v0, v1, v6}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v1

    invoke-virtual {v1, v5}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    invoke-virtual {v2}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v2

    new-array v6, v5, [Ljava/lang/Object;

    aput-object v2, v6, v4

    invoke-virtual {v1, v10, v6}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_2

    const/4 v1, 0x3

    new-array v2, v1, [Ljava/lang/Class;

    const-class v6, Landroid/content/Context;

    aput-object v6, v2, v4

    aput-object v7, v2, v5

    aput-object v7, v2, v9

    const-string v6, "install"

    invoke-virtual {v0, v6, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    invoke-virtual {v0, v5}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    new-array v1, v1, [Ljava/lang/Object;

    aput-object p0, v1, v4

    sget-object p0, Lcom/nc/uncheck/SigFix;->CERT_B64:Ljava/lang/String;

    aput-object p0, v1, v5

    sget-object p0, Lcom/nc/uncheck/SigFix;->sOriginalApp:Ljava/lang/String;

    aput-object p0, v1, v9

    invoke-virtual {v0, v10, v1}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object p0

    sget-object v0, Ljava/lang/Boolean;->TRUE:Ljava/lang/Boolean;

    invoke-virtual {v0, p0}, Ljava/lang/Boolean;->equals(Ljava/lang/Object;)Z

    move-result p0

    new-instance v0, Ljava/lang/StringBuilder;

    const-string v1, "payload install() \u8c03\u7528\u5b8c\u6210: javaOk="

    invoke-direct {v0, v1}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v0, p0}, Ljava/lang/StringBuilder;->append(Z)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    invoke-static {v3, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    return p0

    :catchall_2
    move-exception p0

    const-string v0, "setPayloadPath \u5931\u8d25\uff08Proxy \u65e0\u6cd5\u6784\u5efa\uff09"

    invoke-static {v3, v0, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    new-instance v0, Ljava/lang/IllegalStateException;

    const-string v1, "setPayloadPath \u5931\u8d25"

    invoke-direct {v0, v1, p0}, Ljava/lang/IllegalStateException;-><init>(Ljava/lang/String;Ljava/lang/Throwable;)V

    throw v0

    :cond_2
    :try_start_4
    new-instance p0, Ljava/lang/IllegalStateException;

    const-string v0, "loadClass \u8fd4\u56de null: com.nc.uncheck.SigFixImpl"

    invoke-direct {p0, v0}, Ljava/lang/IllegalStateException;-><init>(Ljava/lang/String;)V

    throw p0
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_3

    :catchall_3
    move-exception p0

    const-string v0, "DexFile \u5f15\u5bfc\u5931\u8d25"

    invoke-static {v3, v0, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    throw p0
.end method

.method private static callGetPackageArchiveInfo(Landroid/content/pm/PackageManager;Ljava/lang/String;ILjava/lang/Object;)Landroid/content/pm/PackageInfo;
    .locals 6

    if-eqz p3, :cond_0

    :try_start_0
    const-string p2, "android.content.pm.PackageManager$PackageInfoFlags"

    invoke-static {p2}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object p2

    invoke-virtual {p0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v0

    const-string v1, "getPackageArchiveInfo"

    const/4 v2, 0x2

    new-array v3, v2, [Ljava/lang/Class;

    const-class v4, Ljava/lang/String;

    const/4 v5, 0x0

    aput-object v4, v3, v5

    const/4 v4, 0x1

    aput-object p2, v3, v4

    invoke-virtual {v0, v1, v3}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object p2

    new-array v0, v2, [Ljava/lang/Object;

    aput-object p1, v0, v5

    aput-object p3, v0, v4

    invoke-virtual {p2, p0, v0}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object p0

    check-cast p0, Landroid/content/pm/PackageInfo;

    return-object p0

    :cond_0
    invoke-virtual {p0, p1, p2}, Landroid/content/pm/PackageManager;->getPackageArchiveInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;

    move-result-object p0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    return-object p0

    :catchall_0
    move-exception p0

    const-string p1, "SigFix"

    const-string p2, "getPackageArchiveInfo \u539f\u59cb\u8c03\u7528\u5931\u8d25"

    invoke-static {p1, p2, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    const/4 p0, 0x0

    return-object p0
.end method

.method private static copyN(Ljava/io/InputStream;Ljava/io/OutputStream;J)V
    .locals 4
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    const/high16 v0, 0x10000

    new-array v0, v0, [B

    :goto_0
    const-wide/16 v1, 0x0

    cmp-long v3, p2, v1

    if-lez v3, :cond_1

    const-wide/32 v1, 0x10000

    invoke-static {p2, p3, v1, v2}, Ljava/lang/Math;->min(JJ)J

    move-result-wide v1

    long-to-int v2, v1

    const/4 v1, 0x0

    invoke-virtual {p0, v0, v1, v2}, Ljava/io/InputStream;->read([BII)I

    move-result v2

    if-ltz v2, :cond_0

    invoke-virtual {p1, v0, v1, v2}, Ljava/io/OutputStream;->write([BII)V

    int-to-long v1, v2

    sub-long/2addr p2, v1

    goto :goto_0

    :cond_0
    new-instance p0, Ljava/io/EOFException;

    invoke-direct {p0}, Ljava/io/EOFException;-><init>()V

    throw p0

    :cond_1
    return-void
.end method

.method private static crc32([B)J
    .locals 2

    new-instance v0, Ljava/util/zip/CRC32;

    invoke-direct {v0}, Ljava/util/zip/CRC32;-><init>()V

    invoke-virtual {v0, p0}, Ljava/util/zip/CRC32;->update([B)V

    invoke-virtual {v0}, Ljava/util/zip/CRC32;->getValue()J

    move-result-wide v0

    return-wide v0
.end method

.method private static ensureOriginOriginalManifest(Landroid/content/Context;Ljava/io/File;Ljava/lang/String;)V
    .locals 7

    const-string v0, "SigFix"

    :try_start_0
    new-instance v1, Ljava/util/zip/CRC32;

    invoke-direct {v1}, Ljava/util/zip/CRC32;-><init>()V

    invoke-static {p0, v1}, Lcom/nc/uncheck/SigFix;->originManifestReplacements(Landroid/content/Context;Ljava/util/zip/CRC32;)Ljava/util/HashMap;

    move-result-object v2

    if-nez v2, :cond_0

    goto :goto_0

    :cond_0
    invoke-virtual {v1}, Ljava/util/zip/CRC32;->getValue()J

    move-result-wide v3

    new-instance v1, Ljava/io/File;

    invoke-virtual {p1}, Ljava/io/File;->getParentFile()Ljava/io/File;

    move-result-object v5

    const-string v6, "sigfix-origin.m0"

    invoke-direct {v1, v5, v6}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v1}, Ljava/io/File;->isFile()Z

    move-result v5

    if-eqz v5, :cond_1

    invoke-static {v3, v4}, Ljava/lang/Long;->toString(J)Ljava/lang/String;

    move-result-object v5

    invoke-static {v1}, Lcom/nc/uncheck/SigFix;->readSmallText(Ljava/io/File;)Ljava/lang/String;

    move-result-object v6

    invoke-virtual {v5, v6}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v5

    if-eqz v5, :cond_1

    :goto_0
    return-void

    :cond_1
    invoke-static {p0, p1, p2, v2}, Lcom/nc/uncheck/SigFix;->rebuildOriginWithManifest(Landroid/content/Context;Ljava/io/File;Ljava/lang/String;Ljava/util/HashMap;)V

    invoke-static {v1, v3, v4}, Lcom/nc/uncheck/SigFix;->writeMarkerAtomic(Ljava/io/File;J)V

    const-string p0, "origin \u5df2\u6062\u590d\u539f\u59cb Manifest\uff08\u4fdd\u7559 Signing Block\uff09"

    invoke-static {v0, p0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    return-void

    :catchall_0
    move-exception p0

    const-string p1, "\u6062\u590d origin \u539f\u59cb Manifest \u5931\u8d25\uff08\u4e0d\u5f71\u54cd\u529f\u80fd\uff09"

    invoke-static {v0, p1, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    return-void
.end method

.method private static extractApkSigningBlock(Ljava/io/File;)[B
    .locals 14

    const/4 v0, 0x0

    :try_start_0
    new-instance v1, Ljava/io/RandomAccessFile;

    const-string v2, "r"

    invoke-direct {v1, p0, v2}, Ljava/io/RandomAccessFile;-><init>(Ljava/io/File;Ljava/lang/String;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_6

    :try_start_1
    invoke-virtual {v1}, Ljava/io/RandomAccessFile;->length()J

    move-result-wide v2

    const-wide/32 v4, 0x10015

    invoke-static {v2, v3, v4, v5}, Ljava/lang/Math;->min(JJ)J

    move-result-wide v4

    long-to-int p0, v4

    new-array v4, p0, [B

    int-to-long v5, p0

    sub-long v5, v2, v5

    invoke-virtual {v1, v5, v6}, Ljava/io/RandomAccessFile;->seek(J)V

    invoke-virtual {v1, v4}, Ljava/io/RandomAccessFile;->readFully([B)V

    add-int/lit8 v5, p0, -0x16

    :goto_0
    const/16 v6, 0x8

    if-ltz v5, :cond_1

    aget-byte v7, v4, v5

    const/16 v8, 0x50

    if-ne v7, v8, :cond_0

    add-int/lit8 v7, v5, 0x1

    aget-byte v7, v4, v7

    const/16 v8, 0x4b

    if-ne v7, v8, :cond_0

    add-int/lit8 v7, v5, 0x2

    aget-byte v7, v4, v7

    const/4 v8, 0x5

    if-ne v7, v8, :cond_0

    add-int/lit8 v7, v5, 0x3

    aget-byte v7, v4, v7

    const/4 v8, 0x6

    if-ne v7, v8, :cond_0

    add-int/lit8 v7, v5, 0x14

    aget-byte v7, v4, v7

    and-int/lit16 v7, v7, 0xff

    add-int/lit8 v8, v5, 0x15

    aget-byte v8, v4, v8
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_5

    and-int/lit16 v8, v8, 0xff

    shl-int/2addr v8, v6

    or-int/2addr v7, v8

    add-int/lit8 v8, v5, 0x16

    add-int/2addr v8, v7

    if-ne v8, p0, :cond_0

    goto :goto_1

    :cond_0
    add-int/lit8 v5, v5, -0x1

    goto :goto_0

    :cond_1
    const/4 v5, -0x1

    :goto_1
    if-gez v5, :cond_2

    :try_start_2
    invoke-virtual {v1}, Ljava/io/RandomAccessFile;->close()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    :catchall_0
    return-object v0

    :cond_2
    add-int/lit8 p0, v5, 0x10

    :try_start_3
    aget-byte p0, v4, p0

    and-int/lit16 p0, p0, 0xff

    int-to-long v7, p0

    add-int/lit8 p0, v5, 0x11

    aget-byte p0, v4, p0

    and-int/lit16 p0, p0, 0xff

    int-to-long v9, p0

    shl-long/2addr v9, v6

    or-long/2addr v7, v9

    add-int/lit8 p0, v5, 0x12

    aget-byte p0, v4, p0

    and-int/lit16 p0, p0, 0xff

    int-to-long v9, p0

    const/16 p0, 0x10

    shl-long/2addr v9, p0

    or-long/2addr v7, v9

    add-int/lit8 v5, v5, 0x13

    aget-byte v4, v4, v5

    and-int/lit16 v4, v4, 0xff

    int-to-long v4, v4

    const/16 v9, 0x18

    shl-long/2addr v4, v9

    or-long/2addr v4, v7

    const-wide/16 v7, 0x20

    cmp-long v10, v4, v7

    if-ltz v10, :cond_9

    const-wide/16 v10, 0x16

    sub-long/2addr v2, v10

    cmp-long v10, v4, v2

    if-lez v10, :cond_3

    goto :goto_5

    :cond_3
    new-array v2, v9, [B

    const-wide/16 v9, 0x18

    sub-long v9, v4, v9

    invoke-virtual {v1, v9, v10}, Ljava/io/RandomAccessFile;->seek(J)V

    invoke-virtual {v1, v2}, Ljava/io/RandomAccessFile;->readFully([B)V

    const-string v3, "APK Sig Block 42"

    const-string v9, "US-ASCII"

    invoke-virtual {v3, v9}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B

    move-result-object v3

    const/4 v9, 0x0

    const/4 v10, 0x0

    :goto_2
    if-ge v10, p0, :cond_5

    add-int/lit8 v11, v10, 0x8

    aget-byte v11, v2, v11

    aget-byte v12, v3, v10
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_5

    if-eq v11, v12, :cond_4

    :try_start_4
    invoke-virtual {v1}, Ljava/io/RandomAccessFile;->close()V
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_1

    :catchall_1
    return-object v0

    :cond_4
    add-int/lit8 v10, v10, 0x1

    goto :goto_2

    :cond_5
    const-wide/16 v10, 0x0

    :goto_3
    if-ge v9, v6, :cond_6

    :try_start_5
    aget-byte p0, v2, v9

    and-int/lit16 p0, p0, 0xff

    int-to-long v12, p0

    mul-int/lit8 p0, v9, 0x8

    shl-long/2addr v12, p0

    or-long/2addr v10, v12

    add-int/lit8 v9, v9, 0x1

    goto :goto_3

    :cond_6
    const-wide/16 v2, 0x8

    add-long/2addr v10, v2

    cmp-long p0, v10, v7

    if-ltz p0, :cond_8

    cmp-long p0, v10, v4

    if-lez p0, :cond_7

    goto :goto_4

    :cond_7
    sub-long/2addr v4, v10

    long-to-int p0, v10

    new-array p0, p0, [B

    invoke-virtual {v1, v4, v5}, Ljava/io/RandomAccessFile;->seek(J)V

    invoke-virtual {v1, p0}, Ljava/io/RandomAccessFile;->readFully([B)V
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_5

    :try_start_6
    invoke-virtual {v1}, Ljava/io/RandomAccessFile;->close()V
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_2

    :catchall_2
    return-object p0

    :cond_8
    :goto_4
    :try_start_7
    invoke-virtual {v1}, Ljava/io/RandomAccessFile;->close()V
    :try_end_7
    .catchall {:try_start_7 .. :try_end_7} :catchall_3

    :catchall_3
    return-object v0

    :cond_9
    :goto_5
    :try_start_8
    invoke-virtual {v1}, Ljava/io/RandomAccessFile;->close()V
    :try_end_8
    .catchall {:try_start_8 .. :try_end_8} :catchall_4

    :catchall_4
    return-object v0

    :catchall_5
    nop

    goto :goto_6

    :catchall_6
    nop

    move-object v1, v0

    :goto_6
    if-eqz v1, :cond_a

    :try_start_9
    invoke-virtual {v1}, Ljava/io/RandomAccessFile;->close()V
    :try_end_9
    .catchall {:try_start_9 .. :try_end_9} :catchall_7

    :catchall_7
    :cond_a
    return-object v0
.end method

.method private static extractAsset(Landroid/content/Context;Ljava/lang/String;Ljava/io/File;)V
    .locals 5
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    const-string v0, "payload dex \u5df2\u539f\u5b50\u6295\u653e\u5e76\u8bbe\u4e3a\u53ea\u8bfb: canWrite="

    invoke-virtual {p2}, Ljava/io/File;->getParentFile()Ljava/io/File;

    move-result-object v1

    invoke-static {p0, p1, v1}, Lcom/nc/uncheck/SigFix;->extractAssetToTemp(Landroid/content/Context;Ljava/lang/String;Ljava/io/File;)Ljava/io/File;

    move-result-object p0

    :try_start_0
    invoke-virtual {p0}, Ljava/io/File;->setReadOnly()Z

    invoke-virtual {p0}, Ljava/io/File;->canWrite()Z

    move-result p1
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    const-string v1, "SigFix"

    if-eqz p1, :cond_0

    :try_start_1
    const-string p1, "setReadOnly() \u672a\u751f\u6548\uff0c\u5c1d\u8bd5 chmod"

    invoke-static {v1, p1}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    :try_start_2
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;

    move-result-object p1

    const/4 v2, 0x3

    new-array v2, v2, [Ljava/lang/String;

    const-string v3, "chmod"

    const/4 v4, 0x0

    aput-object v3, v2, v4

    const-string v3, "400"

    const/4 v4, 0x1

    aput-object v3, v2, v4

    invoke-virtual {p0}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v3

    const/4 v4, 0x2

    aput-object v3, v2, v4

    invoke-virtual {p1, v2}, Ljava/lang/Runtime;->exec([Ljava/lang/String;)Ljava/lang/Process;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/Process;->waitFor()I
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    :catchall_0
    :cond_0
    :try_start_3
    invoke-static {p0, p2}, Lcom/nc/uncheck/SigFix;->atomicReplace(Ljava/io/File;Ljava/io/File;)V

    const/4 p0, 0x0

    new-instance p1, Ljava/lang/StringBuilder;

    invoke-direct {p1, v0}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {p2}, Ljava/io/File;->canWrite()Z

    move-result p2

    invoke-virtual {p1, p2}, Ljava/lang/StringBuilder;->append(Z)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {v1, p1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    return-void

    :catchall_1
    move-exception p1

    if-eqz p0, :cond_1

    invoke-virtual {p0}, Ljava/io/File;->exists()Z

    move-result p2

    if-eqz p2, :cond_1

    invoke-virtual {p0}, Ljava/io/File;->delete()Z

    :cond_1
    throw p1
.end method

.method private static extractAssetToTemp(Landroid/content/Context;Ljava/lang/String;Ljava/io/File;)Ljava/io/File;
    .locals 0
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;

    move-result-object p0

    invoke-virtual {p0, p1}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;

    move-result-object p0

    :try_start_0
    invoke-static {p0, p2}, Lcom/nc/uncheck/SigFixAtomic;->extractToTemp(Ljava/io/InputStream;Ljava/io/File;)Ljava/io/File;

    move-result-object p1
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    :try_start_1
    invoke-virtual {p0}, Ljava/io/InputStream;->close()V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    :catchall_0
    return-object p1

    :catchall_1
    move-exception p1

    :try_start_2
    invoke-virtual {p0}, Ljava/io/InputStream;->close()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_2

    :catchall_2
    throw p1
.end method

.method private static declared-synchronized fakeSignatures()[Landroid/content/pm/Signature;
    .locals 5

    const-class v0, Lcom/nc/uncheck/SigFix;

    monitor-enter v0

    :try_start_0
    sget-object v1, Lcom/nc/uncheck/SigFix;->sFakeSig:[Landroid/content/pm/Signature;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    if-eqz v1, :cond_0

    monitor-exit v0

    return-object v1

    :cond_0
    :try_start_1
    sget-object v1, Lcom/nc/uncheck/SigFix;->CERT_B64:Ljava/lang/String;

    if-eqz v1, :cond_1

    invoke-virtual {v1}, Ljava/lang/String;->isEmpty()Z

    move-result v1

    if-eqz v1, :cond_2

    :cond_1
    sget-object v1, Lcom/nc/uncheck/SigFix;->sAppCtx:Landroid/content/Context;

    if-eqz v1, :cond_2

    invoke-static {v1}, Lcom/nc/uncheck/SigFix;->readCertFromConfig(Landroid/content/Context;)Ljava/lang/String;

    move-result-object v1

    sput-object v1, Lcom/nc/uncheck/SigFix;->CERT_B64:Ljava/lang/String;

    :cond_2
    sget-object v1, Lcom/nc/uncheck/SigFix;->CERT_B64:Ljava/lang/String;

    if-eqz v1, :cond_4

    invoke-virtual {v1}, Ljava/lang/String;->isEmpty()Z

    move-result v1

    if-eqz v1, :cond_3

    goto :goto_0

    :cond_3
    sget-object v1, Lcom/nc/uncheck/SigFix;->CERT_B64:Ljava/lang/String;

    const/4 v2, 0x0

    invoke-static {v1, v2}, Landroid/util/Base64;->decode(Ljava/lang/String;I)[B

    move-result-object v1

    const/4 v3, 0x1

    new-array v3, v3, [Landroid/content/pm/Signature;

    new-instance v4, Landroid/content/pm/Signature;

    invoke-direct {v4, v1}, Landroid/content/pm/Signature;-><init>([B)V

    aput-object v4, v3, v2

    sput-object v3, Lcom/nc/uncheck/SigFix;->sFakeSig:[Landroid/content/pm/Signature;
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    goto :goto_1

    :cond_4
    :goto_0
    monitor-exit v0

    const/4 v0, 0x0

    return-object v0

    :catchall_0
    move-exception v1

    :try_start_2
    const-string v2, "SigFix"

    const-string v3, "\u6784\u9020\u4f2a\u9020\u8bc1\u4e66\u5931\u8d25"

    invoke-static {v2, v3, v1}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    :goto_1
    sget-object v1, Lcom/nc/uncheck/SigFix;->sFakeSig:[Landroid/content/pm/Signature;
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_1

    monitor-exit v0

    return-object v1

    :catchall_1
    move-exception v1

    :try_start_3
    monitor-exit v0
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    throw v1
.end method

.method public static getPackageArchiveInfo(Landroid/content/pm/PackageManager;Ljava/lang/String;I)Landroid/content/pm/PackageInfo;
    .locals 1

    const/4 v0, 0x0

    invoke-static {p0, p1, p2, v0}, Lcom/nc/uncheck/SigFix;->getPackageArchiveInfoInternal(Landroid/content/pm/PackageManager;Ljava/lang/String;ILjava/lang/Object;)Landroid/content/pm/PackageInfo;

    move-result-object p0

    return-object p0
.end method

.method public static getPackageArchiveInfoFlags(Landroid/content/pm/PackageManager;Ljava/lang/String;Ljava/lang/Object;)Landroid/content/pm/PackageInfo;
    .locals 1

    const/4 v0, 0x0

    invoke-static {p0, p1, v0, p2}, Lcom/nc/uncheck/SigFix;->getPackageArchiveInfoInternal(Landroid/content/pm/PackageManager;Ljava/lang/String;ILjava/lang/Object;)Landroid/content/pm/PackageInfo;

    move-result-object p0

    return-object p0
.end method

.method private static getPackageArchiveInfoInternal(Landroid/content/pm/PackageManager;Ljava/lang/String;ILjava/lang/Object;)Landroid/content/pm/PackageInfo;
    .locals 17

    move-object/from16 v0, p0

    move-object/from16 v1, p1

    const-string v2, "sh"

    const/4 v3, 0x0

    if-nez v0, :cond_0

    return-object v3

    :cond_0
    invoke-static/range {p0 .. p3}, Lcom/nc/uncheck/SigFix;->callGetPackageArchiveInfo(Landroid/content/pm/PackageManager;Ljava/lang/String;ILjava/lang/Object;)Landroid/content/pm/PackageInfo;

    move-result-object v4

    const-string v5, "SigFix"

    const/4 v6, 0x0

    if-nez v4, :cond_9

    :try_start_0
    sget-object v7, Lcom/nc/uncheck/SigFix;->sAppCtx:Landroid/content/Context;

    const-wide/16 v8, 0x0

    const/4 v10, 0x1

    if-eqz v7, :cond_3

    if-eqz v1, :cond_3

    invoke-virtual {v1}, Ljava/lang/String;->length()I

    move-result v11
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_5

    if-lez v11, :cond_3

    :try_start_1
    invoke-virtual {v7}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v11

    if-nez v11, :cond_1

    goto :goto_0

    :cond_1
    invoke-virtual {v7}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v11

    iget-object v11, v11, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    goto :goto_1

    :catchall_0
    nop

    :goto_0
    move-object v11, v3

    :goto_1
    if-eqz v11, :cond_2

    :try_start_2
    invoke-virtual {v1, v11}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v12
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_5

    if-eqz v12, :cond_2

    :goto_2
    move-object v1, v11

    const/4 v11, 0x1

    goto :goto_3

    :cond_2
    if-eqz v11, :cond_3

    :try_start_3
    invoke-virtual {v7}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v12

    iget-object v12, v12, Landroid/content/pm/ApplicationInfo;->dataDir:Ljava/lang/String;

    new-instance v13, Ljava/io/File;

    invoke-direct {v13, v1}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    new-instance v14, Ljava/io/File;

    invoke-direct {v14, v11}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    if-eqz v12, :cond_3

    new-instance v15, Ljava/lang/StringBuilder;

    invoke-direct {v15}, Ljava/lang/StringBuilder;-><init>()V

    invoke-virtual {v15, v12}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v12

    const-string v15, "/"

    invoke-virtual {v12, v15}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v12

    invoke-virtual {v12}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v12

    invoke-virtual {v1, v12}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z

    move-result v12

    if-eqz v12, :cond_3

    invoke-virtual {v13}, Ljava/io/File;->length()J

    move-result-wide v15

    cmp-long v12, v15, v8

    if-lez v12, :cond_3

    invoke-virtual {v13}, Ljava/io/File;->length()J

    move-result-wide v12

    invoke-virtual {v14}, Ljava/io/File;->length()J

    move-result-wide v14
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    cmp-long v16, v12, v14

    if-nez v16, :cond_3

    goto :goto_2

    :catchall_1
    nop

    :cond_3
    const/4 v11, 0x0

    :goto_3
    if-eqz v11, :cond_6

    :try_start_4
    const-string v11, "nc_arch_"

    const-string v12, ".apk"

    invoke-virtual {v7}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;

    move-result-object v7

    invoke-static {v11, v12, v7}, Ljava/io/File;->createTempFile(Ljava/lang/String;Ljava/lang/String;Ljava/io/File;)Ljava/io/File;

    move-result-object v7
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_5

    :try_start_5
    invoke-virtual {v7}, Ljava/io/File;->delete()Z

    new-instance v11, Ljava/lang/ProcessBuilder;

    const/4 v12, 0x5

    new-array v12, v12, [Ljava/lang/String;

    aput-object v2, v12, v6

    const-string v13, "-c"

    aput-object v13, v12, v10

    const-string v13, "cp \"$NC_ARCHIVE_SRC\" \"$1\""

    const/4 v14, 0x2

    aput-object v13, v12, v14

    const/4 v13, 0x3

    aput-object v2, v12, v13

    invoke-virtual {v7}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v2

    const/4 v13, 0x4

    aput-object v2, v12, v13

    invoke-direct {v11, v12}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V

    invoke-virtual {v11, v10}, Ljava/lang/ProcessBuilder;->redirectErrorStream(Z)Ljava/lang/ProcessBuilder;

    move-result-object v2

    invoke-virtual {v2}, Ljava/lang/ProcessBuilder;->environment()Ljava/util/Map;

    move-result-object v10

    const-string v11, "NC_ARCHIVE_SRC"

    invoke-interface {v10, v11, v1}, Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;

    invoke-virtual {v2}, Ljava/lang/ProcessBuilder;->start()Ljava/lang/Process;

    move-result-object v1
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_3

    :try_start_6
    invoke-virtual {v1}, Ljava/lang/Process;->getInputStream()Ljava/io/InputStream;

    move-result-object v2

    if-eqz v2, :cond_5

    const/16 v10, 0x100

    new-array v10, v10, [B

    :goto_4
    invoke-virtual {v2, v10}, Ljava/io/InputStream;->read([B)I

    move-result v11

    if-ltz v11, :cond_4

    goto :goto_4

    :cond_4
    invoke-virtual {v2}, Ljava/io/InputStream;->close()V
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_2

    :catchall_2
    :cond_5
    :try_start_7
    invoke-virtual {v1}, Ljava/lang/Process;->waitFor()I

    move-result v2

    invoke-virtual {v1}, Ljava/lang/Process;->destroy()V

    if-nez v2, :cond_7

    invoke-virtual {v7}, Ljava/io/File;->isFile()Z

    move-result v1

    if-eqz v1, :cond_7

    invoke-virtual {v7}, Ljava/io/File;->length()J

    move-result-wide v1

    cmp-long v10, v1, v8

    if-lez v10, :cond_7

    invoke-virtual {v7}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v1

    move/from16 v2, p2

    move-object/from16 v8, p3

    invoke-static {v0, v1, v2, v8}, Lcom/nc/uncheck/SigFix;->callGetPackageArchiveInfo(Landroid/content/pm/PackageManager;Ljava/lang/String;ILjava/lang/Object;)Landroid/content/pm/PackageInfo;

    move-result-object v0
    :try_end_7
    .catchall {:try_start_7 .. :try_end_7} :catchall_3

    move-object v4, v0

    goto :goto_5

    :catchall_3
    move-exception v0

    goto :goto_7

    :cond_6
    move-object v7, v3

    :cond_7
    :goto_5
    if-eqz v7, :cond_9

    :goto_6
    :try_start_8
    invoke-virtual {v7}, Ljava/io/File;->delete()Z
    :try_end_8
    .catchall {:try_start_8 .. :try_end_8} :catchall_4

    goto :goto_8

    :catchall_4
    nop

    goto :goto_8

    :catchall_5
    move-exception v0

    move-object v7, v3

    :goto_7
    :try_start_9
    const-string v1, "getPackageArchiveInfo fallback \u5931\u8d25"

    invoke-static {v5, v1, v0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    :try_end_9
    .catchall {:try_start_9 .. :try_end_9} :catchall_6

    if-eqz v7, :cond_9

    goto :goto_6

    :catchall_6
    move-exception v0

    if-eqz v7, :cond_8

    :try_start_a
    invoke-virtual {v7}, Ljava/io/File;->delete()Z
    :try_end_a
    .catchall {:try_start_a .. :try_end_a} :catchall_7

    :catchall_7
    :cond_8
    throw v0

    :cond_9
    :goto_8
    if-eqz v4, :cond_d

    :try_start_b
    sget-object v0, Lcom/nc/uncheck/SigFix;->sAppCtx:Landroid/content/Context;

    if-nez v0, :cond_a

    goto :goto_9

    :cond_a
    invoke-virtual {v0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;

    move-result-object v3

    :goto_9
    if-eqz v3, :cond_d

    iget-object v0, v4, Landroid/content/pm/PackageInfo;->packageName:Ljava/lang/String;

    if-eqz v0, :cond_b

    iget-object v0, v4, Landroid/content/pm/PackageInfo;->packageName:Ljava/lang/String;

    invoke-virtual {v3, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-eqz v0, :cond_d

    :cond_b
    invoke-static {}, Lcom/nc/uncheck/SigFix;->fakeSignatures()[Landroid/content/pm/Signature;

    move-result-object v0

    if-eqz v0, :cond_d

    iput-object v0, v4, Landroid/content/pm/PackageInfo;->signatures:[Landroid/content/pm/Signature;

    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v2, 0x1c

    if-lt v1, v2, :cond_d

    iget-object v1, v4, Landroid/content/pm/PackageInfo;->signingInfo:Landroid/content/pm/SigningInfo;
    :try_end_b
    .catchall {:try_start_b .. :try_end_b} :catchall_9

    if-eqz v1, :cond_d

    :try_start_c
    iget-object v1, v4, Landroid/content/pm/PackageInfo;->signingInfo:Landroid/content/pm/SigningInfo;

    invoke-virtual {v1}, Landroid/content/pm/SigningInfo;->getApkContentsSigners()[Landroid/content/pm/Signature;

    move-result-object v1

    if-eqz v1, :cond_c

    array-length v2, v1

    if-lez v2, :cond_c

    const/4 v2, 0x0

    :goto_a
    array-length v3, v1

    if-ge v2, v3, :cond_c

    aget-object v3, v0, v6

    aput-object v3, v1, v2
    :try_end_c
    .catchall {:try_start_c .. :try_end_c} :catchall_8

    add-int/lit8 v2, v2, 0x1

    goto :goto_a

    :catchall_8
    :cond_c
    :try_start_d
    iget-object v1, v4, Landroid/content/pm/PackageInfo;->signingInfo:Landroid/content/pm/SigningInfo;

    invoke-virtual {v1}, Landroid/content/pm/SigningInfo;->getSigningCertificateHistory()[Landroid/content/pm/Signature;

    move-result-object v1

    if-eqz v1, :cond_d

    array-length v2, v1

    if-lez v2, :cond_d

    const/4 v2, 0x0

    :goto_b
    array-length v3, v1

    if-ge v2, v3, :cond_d

    aget-object v3, v0, v6

    aput-object v3, v1, v2
    :try_end_d
    .catchall {:try_start_d .. :try_end_d} :catchall_a

    add-int/lit8 v2, v2, 0x1

    goto :goto_b

    :catchall_9
    move-exception v0

    const-string v1, "getPackageArchiveInfo \u7b7e\u540d\u66ff\u6362\u5931\u8d25"

    invoke-static {v5, v1, v0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    :catchall_a
    :cond_d
    return-object v4
.end method

.method private static injectApkSigningBlock(Ljava/io/File;[B)V
    .locals 24
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    move-object/from16 v0, p0

    move-object/from16 v1, p1

    new-instance v2, Ljava/io/RandomAccessFile;

    const-string v3, "r"

    invoke-direct {v2, v0, v3}, Ljava/io/RandomAccessFile;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v2}, Ljava/io/RandomAccessFile;->length()J

    move-result-wide v3

    const-wide/16 v5, 0x16

    cmp-long v7, v3, v5

    if-gez v7, :cond_0

    invoke-virtual {v2}, Ljava/io/RandomAccessFile;->close()V

    return-void

    :cond_0
    const/16 v7, 0x16

    new-array v7, v7, [B

    sub-long/2addr v3, v5

    invoke-virtual {v2, v3, v4}, Ljava/io/RandomAccessFile;->seek(J)V

    invoke-virtual {v2, v7}, Ljava/io/RandomAccessFile;->readFully([B)V

    invoke-virtual {v2}, Ljava/io/RandomAccessFile;->close()V

    const/4 v2, 0x0

    aget-byte v5, v7, v2

    const/16 v6, 0x50

    if-ne v5, v6, :cond_4

    const/4 v5, 0x1

    aget-byte v6, v7, v5

    const/16 v8, 0x4b

    if-ne v6, v8, :cond_4

    const/4 v6, 0x2

    aget-byte v8, v7, v6

    const/4 v9, 0x5

    if-ne v8, v9, :cond_4

    const/4 v8, 0x3

    aget-byte v9, v7, v8

    const/4 v10, 0x6

    if-eq v9, v10, :cond_1

    goto/16 :goto_0

    :cond_1
    const/16 v9, 0x10

    aget-byte v10, v7, v9

    and-int/lit16 v10, v10, 0xff

    int-to-long v10, v10

    const/16 v12, 0x11

    aget-byte v12, v7, v12

    and-int/lit16 v12, v12, 0xff

    int-to-long v12, v12

    const/16 v14, 0x8

    shl-long/2addr v12, v14

    or-long/2addr v10, v12

    const/16 v12, 0x12

    aget-byte v12, v7, v12

    and-int/lit16 v12, v12, 0xff

    int-to-long v12, v12

    shl-long/2addr v12, v9

    or-long/2addr v10, v12

    const/16 v12, 0x13

    aget-byte v12, v7, v12

    and-int/lit16 v12, v12, 0xff

    int-to-long v12, v12

    const/16 v15, 0x18

    shl-long/2addr v12, v15

    or-long/2addr v10, v12

    const-wide/16 v12, 0x0

    cmp-long v16, v10, v12

    if-ltz v16, :cond_4

    cmp-long v12, v10, v3

    if-lez v12, :cond_2

    goto/16 :goto_0

    :cond_2
    array-length v12, v1

    int-to-long v12, v12

    add-long/2addr v12, v10

    const-wide/16 v16, 0xff

    const/16 v18, 0x8

    const/16 v19, 0x18

    and-long v14, v12, v16

    long-to-int v15, v14

    int-to-byte v14, v15

    shr-long v20, v12, v18

    const/4 v15, 0x1

    const/16 v18, 0x2

    and-long v5, v20, v16

    long-to-int v6, v5

    int-to-byte v5, v6

    shr-long v20, v12, v9

    move-wide/from16 v22, v3

    const/4 v4, 0x0

    and-long v2, v20, v16

    long-to-int v3, v2

    int-to-byte v2, v3

    shr-long v12, v12, v19

    and-long v12, v12, v16

    long-to-int v3, v12

    int-to-byte v3, v3

    const/4 v6, 0x4

    new-array v6, v6, [B

    aput-byte v14, v6, v4

    aput-byte v5, v6, v15

    aput-byte v2, v6, v18

    aput-byte v3, v6, v8

    const-string v2, ".tmp"

    invoke-virtual {v0}, Ljava/io/File;->getParentFile()Ljava/io/File;

    move-result-object v3

    const-string v5, ".sigfix-sb-"

    invoke-static {v5, v2, v3}, Ljava/io/File;->createTempFile(Ljava/lang/String;Ljava/lang/String;Ljava/io/File;)Ljava/io/File;

    move-result-object v2

    :try_start_0
    new-instance v3, Ljava/io/FileInputStream;

    invoke-direct {v3, v0}, Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V

    new-instance v5, Ljava/io/FileOutputStream;

    invoke-direct {v5, v2}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_6

    :try_start_1
    invoke-static {v3, v5, v10, v11}, Lcom/nc/uncheck/SigFix;->copyN(Ljava/io/InputStream;Ljava/io/OutputStream;J)V

    invoke-virtual {v5, v1}, Ljava/io/FileOutputStream;->write([B)V

    sub-long v10, v22, v10

    invoke-static {v3, v5, v10, v11}, Lcom/nc/uncheck/SigFix;->copyN(Ljava/io/InputStream;Ljava/io/OutputStream;J)V

    invoke-virtual {v5, v7, v4, v9}, Ljava/io/FileOutputStream;->write([BII)V

    invoke-virtual {v5, v6}, Ljava/io/FileOutputStream;->write([B)V

    const/16 v1, 0x14

    const/4 v4, 0x2

    invoke-virtual {v5, v7, v1, v4}, Ljava/io/FileOutputStream;->write([BII)V

    invoke-virtual {v5}, Ljava/io/FileOutputStream;->flush()V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_3

    :try_start_2
    invoke-virtual {v5}, Ljava/io/FileOutputStream;->getFD()Ljava/io/FileDescriptor;

    move-result-object v1

    invoke-virtual {v1}, Ljava/io/FileDescriptor;->sync()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    :catchall_0
    :try_start_3
    invoke-virtual {v5}, Ljava/io/FileOutputStream;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    :catchall_1
    :try_start_4
    invoke-virtual {v3}, Ljava/io/FileInputStream;->close()V
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_2

    :catchall_2
    :try_start_5
    invoke-static {v2, v0}, Lcom/nc/uncheck/SigFix;->atomicReplace(Ljava/io/File;Ljava/io/File;)V
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_6

    return-void

    :catchall_3
    move-exception v0

    :try_start_6
    invoke-virtual {v5}, Ljava/io/FileOutputStream;->close()V
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_4

    :catchall_4
    :try_start_7
    invoke-virtual {v3}, Ljava/io/FileInputStream;->close()V
    :try_end_7
    .catchall {:try_start_7 .. :try_end_7} :catchall_5

    :catchall_5
    :try_start_8
    throw v0
    :try_end_8
    .catchall {:try_start_8 .. :try_end_8} :catchall_6

    :catchall_6
    move-exception v0

    if-eqz v2, :cond_3

    invoke-virtual {v2}, Ljava/io/File;->exists()Z

    move-result v1

    if-eqz v1, :cond_3

    invoke-virtual {v2}, Ljava/io/File;->delete()Z

    :cond_3
    throw v0

    :cond_4
    :goto_0
    return-void
.end method

.method public static install(Landroid/content/Context;)V
    .locals 3

    new-instance v0, Ljava/lang/StringBuilder;

    const-string v1, "install() \u8fdb\u5165\uff0cctx="

    invoke-direct {v0, v1}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    if-nez p0, :cond_0

    const-string v1, "null"

    goto :goto_0

    :cond_0
    invoke-virtual {p0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v1

    invoke-virtual {v1}, Ljava/lang/Class;->getName()Ljava/lang/String;

    move-result-object v1

    :goto_0
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    const-string v1, "SigFix"

    invoke-static {v1, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    if-nez p0, :cond_1

    goto/16 :goto_2

    :cond_1
    sget-object v0, Lcom/nc/uncheck/SigFix;->sAppCtx:Landroid/content/Context;

    if-nez v0, :cond_2

    sput-object p0, Lcom/nc/uncheck/SigFix;->sAppCtx:Landroid/content/Context;

    :cond_2
    sget-boolean v0, Lcom/nc/uncheck/SigFix;->sDone:Z

    if-eqz v0, :cond_3

    const-string p0, "\u5df2\u5b89\u88c5\u8fc7\uff0c\u8df3\u8fc7"

    invoke-static {v1, p0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    return-void

    :cond_3
    :try_start_0
    invoke-static {}, Landroid/os/Process;->isIsolated()Z

    move-result v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_1

    :catchall_0
    const/4 v0, 0x0

    :goto_1
    const/4 v2, 0x1

    if-eqz v0, :cond_5

    :try_start_1
    invoke-static {p0}, Lcom/nc/uncheck/SigFix;->readCertFromConfig(Landroid/content/Context;)Ljava/lang/String;
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    :catchall_1
    :try_start_2
    invoke-static {p0}, Lcom/nc/uncheck/SigFix;->installNativeRedirectMemfd(Landroid/content/Context;)Z

    move-result p0

    if-eqz p0, :cond_4

    sput-boolean v2, Lcom/nc/uncheck/SigFix;->sDone:Z

    goto :goto_2

    :cond_4
    const-string p0, "\u9694\u79bb\u8fdb\u7a0b native \u91cd\u5b9a\u5411\u5931\u8d25\uff0c\u7b49\u5f85\u4e0b\u6b21\u91cd\u8bd5"

    invoke-static {v1, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_2

    goto :goto_2

    :catchall_2
    move-exception p0

    const-string v0, "\u9694\u79bb\u8fdb\u7a0b native \u91cd\u5b9a\u5411\u5f02\u5e38"

    invoke-static {v1, v0, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    goto :goto_2

    :cond_5
    sget-object v0, Lcom/nc/uncheck/SigFix;->CERT_B64:Ljava/lang/String;

    if-eqz v0, :cond_6

    invoke-virtual {v0}, Ljava/lang/String;->isEmpty()Z

    move-result v0

    if-eqz v0, :cond_7

    :cond_6
    invoke-static {p0}, Lcom/nc/uncheck/SigFix;->readCertFromConfig(Landroid/content/Context;)Ljava/lang/String;

    move-result-object v0

    sput-object v0, Lcom/nc/uncheck/SigFix;->CERT_B64:Ljava/lang/String;

    :cond_7
    sget-object v0, Lcom/nc/uncheck/SigFix;->CERT_B64:Ljava/lang/String;

    if-eqz v0, :cond_a

    invoke-virtual {v0}, Ljava/lang/String;->isEmpty()Z

    move-result v0

    if-eqz v0, :cond_8

    goto :goto_3

    :cond_8
    :try_start_3
    invoke-virtual {p0}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_4

    :try_start_4
    invoke-static {p0}, Lcom/nc/uncheck/SigFix;->boot(Landroid/content/Context;)Z

    move-result p0

    if-eqz p0, :cond_9

    sput-boolean v2, Lcom/nc/uncheck/SigFix;->sDone:Z

    const-string p0, "\u53bb\u6821\u9a8c\u5f15\u5bfc\u5b8c\u6210\uff08native + Java PM hook \u5747\u751f\u6548\uff09"

    invoke-static {v1, p0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    goto :goto_2

    :cond_9
    const-string p0, "\u53bb\u6821\u9a8c\u672a\u5b8c\u6574\u751f\u6548\uff08\u4e0d\u7f6e\u5b8c\u6210\uff0c\u7b49\u5f85\u4e0b\u4e00\u4e2a\u6ce8\u5165\u70b9\u91cd\u8bd5\uff09"

    invoke-static {v1, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_3

    goto :goto_2

    :catchall_3
    move-exception p0

    const-string v0, "\u5f15\u5bfc\u5931\u8d25\uff08\u53bb\u6821\u9a8c\u672a\u751f\u6548\uff0cApp \u53ef\u6b63\u5e38\u4f7f\u7528\uff09"

    invoke-static {v1, v0, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    :goto_2
    return-void

    :catchall_4
    move-exception p0

    new-instance v0, Ljava/lang/StringBuilder;

    const-string v2, "Context \u5c1a\u672a\u5c31\u7eea\uff08"

    invoke-direct {v0, v2}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {p0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/Class;->getSimpleName()Ljava/lang/String;

    move-result-object p0

    invoke-virtual {v0, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p0

    const-string v0, "\uff09\uff0c\u7b49\u5f85\u4e0b\u4e00\u4e2a\u6ce8\u5165\u70b9\u91cd\u8bd5"

    invoke-virtual {p0, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    invoke-static {v1, p0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    return-void

    :cond_a
    :goto_3
    const-string p0, "\u6ca1\u6709\u53ef\u7528\u8bc1\u4e66\uff08sigfix.json \u7f3a\u5931\u6216\u65e0 cert \u5b57\u6bb5\uff09\uff0c\u653e\u5f03"

    invoke-static {v1, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I

    return-void
.end method

.method private static installNativeRedirect(Landroid/content/Context;)Z
    .locals 20

    move-object/from16 v0, p0

    const-string v1, "nc_sigfix/origin.apk"

    const-string v2, "native \u91cd\u5b9a\u5411\u5df2\u751f\u6548: "

    const-string v3, "native \u5e93\u5df2\u52a0\u8f7d: "

    const-string v4, "\u627e\u4e0d\u5230 native \u5e93: "

    const-string v5, "origin.apk \u5df2\u539f\u5b50\u91ca\u653e: "

    const-string v6, "origin.apk \u5df2\u5b58\u5728\uff0c\u590d\u7528: "

    sget-boolean v7, Lcom/nc/uncheck/SigFix;->sNativeDone:Z

    const/4 v8, 0x1

    const-string v9, "SigFix"

    if-eqz v7, :cond_0

    const-string v0, "native hook \u5df2\u5b89\u88c5\uff0c\u8df3\u8fc7"

    invoke-static {v9, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    return v8

    :cond_0
    const/4 v7, 0x0

    :try_start_0
    invoke-static {v0}, Lcom/nc/uncheck/SigFix;->resolveApkPath(Landroid/content/Context;)Ljava/lang/String;

    move-result-object v10

    if-nez v10, :cond_1

    const-string v0, "\u62ff\u4e0d\u5230\u81ea\u8eab APK \u8def\u5f84\uff0c\u8df3\u8fc7 native \u91cd\u5b9a\u5411"

    invoke-static {v9, v0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    return v7

    :cond_1
    new-instance v11, Ljava/io/File;

    invoke-virtual {v0}, Landroid/content/Context;->getCodeCacheDir()Ljava/io/File;

    move-result-object v12

    const-string v13, "sigfix-origin.apk"

    invoke-direct {v11, v12, v13}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-static {v0, v1}, Lcom/nc/uncheck/SigFix;->assetSize(Landroid/content/Context;Ljava/lang/String;)J

    move-result-wide v12

    new-instance v14, Ljava/io/File;

    invoke-direct {v14, v10}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    invoke-virtual {v14}, Ljava/io/File;->length()J

    move-result-wide v14

    invoke-virtual {v11}, Ljava/io/File;->isFile()Z

    move-result v16
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_3

    const/16 v17, 0x0

    const-string v7, " B"

    if-eqz v16, :cond_3

    const-wide/16 v18, 0x0

    cmp-long v16, v12, v18

    if-lez v16, :cond_3

    :try_start_1
    invoke-virtual {v11}, Ljava/io/File;->length()J

    move-result-wide v18

    cmp-long v16, v18, v12

    if-eqz v16, :cond_2

    cmp-long v16, v14, v12

    if-ltz v16, :cond_3

    invoke-virtual {v11}, Ljava/io/File;->length()J

    move-result-wide v12

    cmp-long v16, v12, v14

    if-nez v16, :cond_3

    :cond_2
    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1, v6}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v11}, Ljava/io/File;->length()J

    move-result-wide v5

    invoke-virtual {v1, v5, v6}, Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v1, v7}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v1

    invoke-static {v9, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    goto :goto_0

    :catchall_0
    move-exception v0

    goto/16 :goto_2

    :cond_3
    const/4 v6, 0x0

    :try_start_2
    invoke-virtual {v11}, Ljava/io/File;->getParentFile()Ljava/io/File;

    move-result-object v12

    invoke-static {v0, v1, v12}, Lcom/nc/uncheck/SigFix;->extractAssetToTemp(Landroid/content/Context;Ljava/lang/String;Ljava/io/File;)Ljava/io/File;

    move-result-object v1
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_2

    :try_start_3
    new-instance v12, Ljava/util/zip/CRC32;

    invoke-direct {v12}, Ljava/util/zip/CRC32;-><init>()V

    invoke-static {v0, v12}, Lcom/nc/uncheck/SigFix;->originManifestReplacements(Landroid/content/Context;Ljava/util/zip/CRC32;)Ljava/util/HashMap;

    move-result-object v13

    if-eqz v13, :cond_4

    invoke-static {v0, v1, v10, v13}, Lcom/nc/uncheck/SigFix;->rebuildOriginWithManifest(Landroid/content/Context;Ljava/io/File;Ljava/lang/String;Ljava/util/HashMap;)V

    :cond_4
    invoke-static {v10, v1}, Lcom/nc/uncheck/SigFix;->alignOriginMetadata(Ljava/lang/String;Ljava/io/File;)V

    invoke-static {v1, v11}, Lcom/nc/uncheck/SigFix;->atomicReplace(Ljava/io/File;Ljava/io/File;)V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    if-eqz v13, :cond_5

    :try_start_4
    new-instance v1, Ljava/io/File;

    invoke-virtual {v11}, Ljava/io/File;->getParentFile()Ljava/io/File;

    move-result-object v13

    const-string v14, "sigfix-origin.m0"

    invoke-direct {v1, v13, v14}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V

    invoke-virtual {v12}, Ljava/util/zip/CRC32;->getValue()J

    move-result-wide v12

    invoke-static {v1, v12, v13}, Lcom/nc/uncheck/SigFix;->writeMarkerAtomic(Ljava/io/File;J)V

    :cond_5
    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1, v5}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v11}, Ljava/io/File;->length()J

    move-result-wide v12

    invoke-virtual {v1, v12, v13}, Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v1, v7}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v1

    invoke-static {v9, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_2

    :goto_0
    :try_start_5
    invoke-static {v0, v11, v10}, Lcom/nc/uncheck/SigFix;->ensureOriginOriginalManifest(Landroid/content/Context;Ljava/io/File;Ljava/lang/String;)V

    invoke-static {v10, v11}, Lcom/nc/uncheck/SigFix;->alignOriginMetadataAtomic(Ljava/lang/String;Ljava/io/File;)V

    invoke-virtual {v0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v0

    iget-object v0, v0, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;

    new-instance v1, Ljava/io/File;

    const-string v5, "libusign.so"

    invoke-direct {v1, v0, v5}, Ljava/io/File;-><init>(Ljava/lang/String;Ljava/lang/String;)V

    invoke-virtual {v1}, Ljava/io/File;->isFile()Z

    move-result v0

    if-nez v0, :cond_6

    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0, v4}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v1}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v1, "\uff08\u8be5 ABI \u672a\u6295\u653e\uff1f\uff09\uff0c\u6309 java-only \u7ee7\u7eed"

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    invoke-static {v9, v0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    return v8

    :cond_6
    invoke-virtual {v1}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v0

    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V

    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0, v3}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v1}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    invoke-static {v9, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    invoke-virtual {v11}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v0

    sget v1, Lcom/nc/uncheck/SigFix;->sHookLevel:I

    invoke-static {v10, v0, v1}, Lcom/nc/uncheck/SigFix;->nativeHookApkPath(Ljava/lang/String;Ljava/lang/String;I)Z

    move-result v0

    if-eqz v0, :cond_7

    sput-boolean v8, Lcom/nc/uncheck/SigFix;->sNativeDone:Z

    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0, v2}, Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V

    invoke-virtual {v0, v10}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v1, " -> "

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v11}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    invoke-static {v9, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    return v8

    :cond_7
    const-string v0, "native \u91cd\u5b9a\u5411\u8fd4\u56de\u5931\u8d25\uff08\u4e0d\u7ee7\u7eed\u88c5 Java\uff0c\u907f\u514d\u8de8\u6e90\u4e0d\u4e00\u81f4\uff09"

    invoke-static {v9, v0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I

    return v17

    :catchall_1
    move-exception v0

    move-object v6, v1

    goto :goto_1

    :catchall_2
    move-exception v0

    :goto_1
    if-eqz v6, :cond_8

    invoke-virtual {v6}, Ljava/io/File;->exists()Z

    move-result v1

    if-eqz v1, :cond_8

    invoke-virtual {v6}, Ljava/io/File;->delete()Z

    :cond_8
    throw v0
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_0

    :catchall_3
    move-exception v0

    const/16 v17, 0x0

    :goto_2
    const-string v1, "native \u91cd\u5b9a\u5411\u5b89\u88c5\u5931\u8d25\uff08\u4e0d\u7ee7\u7eed\u88c5 Java\uff0c\u907f\u514d\u8de8\u6e90\u4e0d\u4e00\u81f4\uff09"

    invoke-static {v9, v1, v0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    return v17
.end method

.method private static installNativeRedirectMemfd(Landroid/content/Context;)Z
    .locals 6

    invoke-static {p0}, Lcom/nc/uncheck/SigFix;->resolveApkPath(Landroid/content/Context;)Ljava/lang/String;

    move-result-object v0

    const/4 v1, 0x0

    const-string v2, "SigFix"

    if-nez v0, :cond_0

    const-string p0, "\u9694\u79bb\u8fdb\u7a0b\u62ff\u4e0d\u5230 APK \u8def\u5f84\uff0c\u8df3\u8fc7"

    invoke-static {v2, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    return v1

    :cond_0
    :try_start_0
    const-string v3, "nc_sigfix/origin.apk"

    invoke-static {p0, v3}, Lcom/nc/uncheck/SigFix;->readAssetBytes(Landroid/content/Context;Ljava/lang/String;)[B

    move-result-object v3
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    if-eqz v3, :cond_5

    array-length v4, v3

    if-nez v4, :cond_1

    goto :goto_2

    :cond_1
    :try_start_1
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v4

    if-nez v4, :cond_2

    const/4 p0, 0x0

    goto :goto_0

    :cond_2
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object p0

    iget-object p0, p0, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;

    :goto_0
    if-nez p0, :cond_3

    const-string p0, "\u9694\u79bb\u8fdb\u7a0b nativeLibraryDir \u4e3a\u7a7a"

    invoke-static {v2, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    return v1

    :cond_3
    new-instance v4, Ljava/io/File;

    const-string v5, "libusign.so"

    invoke-direct {v4, p0, v5}, Ljava/io/File;-><init>(Ljava/lang/String;Ljava/lang/String;)V

    invoke-virtual {v4}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object p0

    invoke-static {p0}, Ljava/lang/System;->load(Ljava/lang/String;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    sget p0, Lcom/nc/uncheck/SigFix;->sHookLevel:I

    invoke-static {v0, v3, p0}, Lcom/nc/uncheck/SigFix;->nativeHookApkPathMemfd(Ljava/lang/String;[BI)Z

    move-result p0

    if-eqz p0, :cond_4

    const-string v0, "\u6210\u529f"

    goto :goto_1

    :cond_4
    const-string v0, "\u5931\u8d25"

    :goto_1
    const-string v1, "\u9694\u79bb\u8fdb\u7a0b native \u91cd\u5b9a\u5411(memfd) "

    invoke-virtual {v1, v0}, Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    invoke-static {v2, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    return p0

    :catchall_0
    move-exception p0

    const-string v0, "\u9694\u79bb\u8fdb\u7a0b\u52a0\u8f7d libusign.so \u5931\u8d25"

    invoke-static {v2, v0, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    :cond_5
    :goto_2
    return v1

    :catchall_1
    move-exception p0

    const-string v0, "\u9694\u79bb\u8fdb\u7a0b\u8bfb\u53d6 origin \u8d44\u4ea7\u5931\u8d25"

    invoke-static {v2, v0, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    return v1
.end method

.method public static instantiateOriginalApplication(Landroid/content/Context;Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/app/Application;
    .locals 8
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    sget-object v0, Lcom/nc/uncheck/SigFix;->sPayloadImpl:Ljava/lang/Class;

    const/4 v1, 0x0

    if-nez v0, :cond_0

    return-object v1

    :cond_0
    const/4 v2, 0x3

    new-array v3, v2, [Ljava/lang/Class;

    const-class v4, Landroid/content/Context;

    const/4 v5, 0x0

    aput-object v4, v3, v5

    const-class v4, Ljava/lang/ClassLoader;

    const/4 v6, 0x1

    aput-object v4, v3, v6

    const-class v4, Ljava/lang/String;

    const/4 v7, 0x2

    aput-object v4, v3, v7

    const-string v4, "instantiateOriginalApplication"

    invoke-virtual {v0, v4, v3}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    invoke-virtual {v0, v6}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    :try_start_0
    new-array v2, v2, [Ljava/lang/Object;

    aput-object p0, v2, v5

    aput-object p1, v2, v6

    aput-object p2, v2, v7

    invoke-virtual {v0, v1, v2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object p0
    :try_end_0
    .catch Ljava/lang/reflect/InvocationTargetException; {:try_start_0 .. :try_end_0} :catch_0

    instance-of p1, p0, Landroid/app/Application;

    if-eqz p1, :cond_1

    check-cast p0, Landroid/app/Application;

    return-object p0

    :cond_1
    return-object v1

    :catch_0
    move-exception p0

    invoke-virtual {p0}, Ljava/lang/reflect/InvocationTargetException;->getCause()Ljava/lang/Throwable;

    move-result-object p1

    if-eqz p1, :cond_2

    invoke-virtual {p0}, Ljava/lang/reflect/InvocationTargetException;->getCause()Ljava/lang/Throwable;

    move-result-object p0

    :cond_2
    throw p0
.end method

.method private static native nativeHookApkPath(Ljava/lang/String;Ljava/lang/String;I)Z
.end method

.method private static native nativeHookApkPathMemfd(Ljava/lang/String;[BI)Z
.end method

.method private static originManifestReplacements(Landroid/content/Context;Ljava/util/zip/CRC32;)Ljava/util/HashMap;
    .locals 14
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "(",
            "Landroid/content/Context;",
            "Ljava/util/zip/CRC32;",
            ")",
            "Ljava/util/HashMap<",
            "Ljava/lang/String;",
            "[B>;"
        }
    .end annotation

    const-string v0, ".bin"

    const-string v1, "origin_dex_"

    const/4 v2, 0x0

    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;

    move-result-object v3

    const-string v4, "nc_sigfix/origin_manifest.bin"

    invoke-virtual {v3, v4}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;

    move-result-object v3
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_a

    :try_start_1
    new-instance v4, Ljava/io/ByteArrayOutputStream;

    invoke-direct {v4}, Ljava/io/ByteArrayOutputStream;-><init>()V

    const/16 v5, 0x2000

    new-array v5, v5, [B

    :goto_0
    invoke-virtual {v3, v5}, Ljava/io/InputStream;->read([B)I

    move-result v6

    const/4 v7, 0x0

    if-lez v6, :cond_0

    invoke-virtual {v4, v5, v7, v6}, Ljava/io/ByteArrayOutputStream;->write([BII)V

    goto :goto_0

    :cond_0
    invoke-virtual {v4}, Ljava/io/ByteArrayOutputStream;->toByteArray()[B

    move-result-object v4

    array-length v6, v4
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_6

    if-nez v6, :cond_2

    if-eqz v3, :cond_1

    :try_start_2
    invoke-virtual {v3}, Ljava/io/InputStream;->close()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    :catchall_0
    :cond_1
    return-object v2

    :cond_2
    :try_start_3
    new-instance v6, Ljava/util/HashMap;

    invoke-direct {v6}, Ljava/util/HashMap;-><init>()V

    const-string v8, "AndroidManifest.xml"

    invoke-virtual {v6, v8, v4}, Ljava/util/HashMap;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;

    if-eqz p1, :cond_3

    invoke-virtual {p1, v4}, Ljava/util/zip/CRC32;->update([B)V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_6

    :cond_3
    :try_start_4
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;

    move-result-object v2

    const-string v4, "nc_sigfix"

    invoke-virtual {v2, v4}, Landroid/content/res/AssetManager;->list(Ljava/lang/String;)[Ljava/lang/String;

    move-result-object v2

    if-eqz v2, :cond_a

    array-length v4, v2

    const/4 v8, 0x0

    :goto_1
    if-ge v8, v4, :cond_a

    aget-object v9, v2, v8

    if-nez v9, :cond_4

    goto :goto_3

    :cond_4
    invoke-virtual {v9, v1}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z

    move-result v10

    if-eqz v10, :cond_9

    invoke-virtual {v9, v0}, Ljava/lang/String;->endsWith(Ljava/lang/String;)Z

    move-result v10

    if-nez v10, :cond_5

    goto :goto_3

    :cond_5
    invoke-virtual {v1}, Ljava/lang/String;->length()I

    move-result v10

    invoke-virtual {v9}, Ljava/lang/String;->length()I

    move-result v11

    invoke-virtual {v0}, Ljava/lang/String;->length()I

    move-result v12

    sub-int/2addr v11, v12

    invoke-virtual {v9, v10, v11}, Ljava/lang/String;->substring(II)Ljava/lang/String;

    move-result-object v10

    invoke-virtual {v10}, Ljava/lang/String;->isEmpty()Z

    move-result v11

    if-eqz v11, :cond_6

    goto :goto_3

    :cond_6
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;

    move-result-object v11

    new-instance v12, Ljava/lang/StringBuilder;

    invoke-direct {v12}, Ljava/lang/StringBuilder;-><init>()V

    const-string v13, "nc_sigfix/"

    invoke-virtual {v12, v13}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v12

    invoke-virtual {v12, v9}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v9

    invoke-virtual {v9}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v9

    invoke-virtual {v11, v9}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;

    move-result-object v9
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_4

    :try_start_5
    new-instance v11, Ljava/io/ByteArrayOutputStream;

    invoke-direct {v11}, Ljava/io/ByteArrayOutputStream;-><init>()V

    :goto_2
    invoke-virtual {v9, v5}, Ljava/io/InputStream;->read([B)I

    move-result v12

    if-lez v12, :cond_7

    invoke-virtual {v11, v5, v7, v12}, Ljava/io/ByteArrayOutputStream;->write([BII)V

    goto :goto_2

    :cond_7
    invoke-virtual {v11}, Ljava/io/ByteArrayOutputStream;->toByteArray()[B

    move-result-object v11

    invoke-virtual {v6, v10, v11}, Ljava/util/HashMap;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;

    if-eqz p1, :cond_8

    invoke-virtual {p1, v11}, Ljava/util/zip/CRC32;->update([B)V
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_1

    :cond_8
    :try_start_6
    invoke-virtual {v9}, Ljava/io/InputStream;->close()V
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_3

    goto :goto_3

    :catchall_1
    move-exception p0

    :try_start_7
    invoke-virtual {v9}, Ljava/io/InputStream;->close()V
    :try_end_7
    .catchall {:try_start_7 .. :try_end_7} :catchall_2

    :catchall_2
    :try_start_8
    throw p0
    :try_end_8
    .catchall {:try_start_8 .. :try_end_8} :catchall_4

    :catchall_3
    :cond_9
    :goto_3
    add-int/lit8 v8, v8, 0x1

    goto :goto_1

    :catchall_4
    nop

    :cond_a
    if-eqz v3, :cond_b

    :try_start_9
    invoke-virtual {v3}, Ljava/io/InputStream;->close()V
    :try_end_9
    .catchall {:try_start_9 .. :try_end_9} :catchall_5

    :catchall_5
    :cond_b
    return-object v6

    :catchall_6
    move-exception p0

    :try_start_a
    const-string p1, "SigFix"

    const-string v0, "\u8bfb\u53d6 origin Manifest \u66ff\u6362\u8d44\u4ea7\u5931\u8d25"

    invoke-static {p1, v0, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    :try_end_a
    .catchall {:try_start_a .. :try_end_a} :catchall_8

    if-eqz v3, :cond_c

    :try_start_b
    invoke-virtual {v3}, Ljava/io/InputStream;->close()V
    :try_end_b
    .catchall {:try_start_b .. :try_end_b} :catchall_7

    :catchall_7
    :cond_c
    return-object v2

    :catchall_8
    move-exception p0

    if-eqz v3, :cond_d

    :try_start_c
    invoke-virtual {v3}, Ljava/io/InputStream;->close()V
    :try_end_c
    .catchall {:try_start_c .. :try_end_c} :catchall_9

    :catchall_9
    :cond_d
    throw p0

    :catchall_a
    return-object v2
.end method

.method private static readAssetBytes(Landroid/content/Context;Ljava/lang/String;)[B
    .locals 3
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;

    move-result-object p0

    invoke-virtual {p0, p1}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;

    move-result-object p0

    :try_start_0
    new-instance p1, Ljava/io/ByteArrayOutputStream;

    invoke-direct {p1}, Ljava/io/ByteArrayOutputStream;-><init>()V

    const/high16 v0, 0x10000

    new-array v0, v0, [B

    :goto_0
    invoke-virtual {p0, v0}, Ljava/io/InputStream;->read([B)I

    move-result v1

    if-lez v1, :cond_0

    const/4 v2, 0x0

    invoke-virtual {p1, v0, v2, v1}, Ljava/io/ByteArrayOutputStream;->write([BII)V

    goto :goto_0

    :cond_0
    invoke-virtual {p1}, Ljava/io/ByteArrayOutputStream;->toByteArray()[B

    move-result-object p1
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    invoke-virtual {p0}, Ljava/io/InputStream;->close()V

    return-object p1

    :catchall_0
    move-exception p1

    invoke-virtual {p0}, Ljava/io/InputStream;->close()V

    throw p1
.end method

.method private static readCertFromConfig(Landroid/content/Context;)Ljava/lang/String;
    .locals 6

    const-string v0, "SigFix"

    const-string v1, ""

    const/4 v2, 0x0

    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;

    move-result-object p0

    const-string v3, "nc_sigfix/sigfix.json"

    invoke-virtual {p0, v3}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;

    move-result-object v2

    new-instance p0, Ljava/io/ByteArrayOutputStream;

    invoke-direct {p0}, Ljava/io/ByteArrayOutputStream;-><init>()V

    const/16 v3, 0x1000

    new-array v3, v3, [B

    :goto_0
    invoke-virtual {v2, v3}, Ljava/io/InputStream;->read([B)I

    move-result v4

    if-lez v4, :cond_0

    const/4 v5, 0x0

    invoke-virtual {p0, v3, v5, v4}, Ljava/io/ByteArrayOutputStream;->write([BII)V

    goto :goto_0

    :cond_0
    new-instance v3, Lorg/json/JSONObject;

    new-instance v4, Ljava/lang/String;

    invoke-virtual {p0}, Ljava/io/ByteArrayOutputStream;->toByteArray()[B

    move-result-object p0

    const-string v5, "UTF-8"

    invoke-direct {v4, p0, v5}, Ljava/lang/String;-><init>([BLjava/lang/String;)V

    invoke-direct {v3, v4}, Lorg/json/JSONObject;-><init>(Ljava/lang/String;)V

    const-string p0, "cert"

    invoke-virtual {v3, p0, v1}, Lorg/json/JSONObject;->optString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object p0

    const-string v4, "originalApp"

    invoke-virtual {v3, v4, v1}, Lorg/json/JSONObject;->optString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v4

    sput-object v4, Lcom/nc/uncheck/SigFix;->sOriginalApp:Ljava/lang/String;

    const-string v4, "hookLevel"

    const/4 v5, 0x6

    invoke-virtual {v3, v4, v5}, Lorg/json/JSONObject;->optInt(Ljava/lang/String;I)I

    move-result v3

    sput v3, Lcom/nc/uncheck/SigFix;->sHookLevel:I

    new-instance v3, Ljava/lang/StringBuilder;

    invoke-direct {v3}, Ljava/lang/StringBuilder;-><init>()V

    const-string v4, "\u4ece sigfix.json \u8bfb\u5230\u8bc1\u4e66: "

    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v3

    invoke-virtual {p0}, Ljava/lang/String;->isEmpty()Z

    move-result v4

    if-eqz v4, :cond_1

    const-string v4, "\u7a7a"

    goto :goto_1

    :cond_1
    new-instance v4, Ljava/lang/StringBuilder;

    invoke-direct {v4}, Ljava/lang/StringBuilder;-><init>()V

    invoke-virtual {p0}, Ljava/lang/String;->length()I

    move-result v5

    invoke-virtual {v4, v5}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object v4

    const-string v5, " \u5b57\u7b26"

    invoke-virtual {v4, v5}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v4

    invoke-virtual {v4}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v4

    :goto_1
    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v3

    const-string v4, "\uff0chookLevel="

    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v3

    sget v4, Lcom/nc/uncheck/SigFix;->sHookLevel:I

    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object v3

    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v3

    invoke-static {v0, v3}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    if-eqz v2, :cond_2

    :try_start_1
    invoke-virtual {v2}, Ljava/io/InputStream;->close()V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    :catchall_0
    :cond_2
    return-object p0

    :catchall_1
    move-exception p0

    :try_start_2
    const-string v3, "\u8bfb sigfix.json \u5931\u8d25"

    invoke-static {v0, v3, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_3

    if-eqz v2, :cond_3

    :try_start_3
    invoke-virtual {v2}, Ljava/io/InputStream;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_2

    :catchall_2
    :cond_3
    return-object v1

    :catchall_3
    move-exception p0

    if-eqz v2, :cond_4

    :try_start_4
    invoke-virtual {v2}, Ljava/io/InputStream;->close()V
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_4

    :catchall_4
    :cond_4
    throw p0
.end method

.method private static readSmallText(Ljava/io/File;)Ljava/lang/String;
    .locals 6

    const-string v0, ""

    const/4 v1, 0x0

    :try_start_0
    new-instance v2, Ljava/io/FileInputStream;

    invoke-direct {v2, p0}, Ljava/io/FileInputStream;-><init>(Ljava/io/File;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_2

    const/16 p0, 0x40

    :try_start_1
    new-array p0, p0, [B

    invoke-virtual {v2, p0}, Ljava/io/FileInputStream;->read([B)I

    move-result v1

    if-gtz v1, :cond_0

    goto :goto_0

    :cond_0
    new-instance v3, Ljava/lang/String;

    const-string v4, "UTF-8"

    const/4 v5, 0x0

    invoke-direct {v3, p0, v5, v1, v4}, Ljava/lang/String;-><init>([BIILjava/lang/String;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    move-object v0, v3

    :goto_0
    :try_start_2
    invoke-virtual {v2}, Ljava/io/FileInputStream;->close()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    :catchall_0
    return-object v0

    :catchall_1
    nop

    move-object v1, v2

    goto :goto_1

    :catchall_2
    nop

    :goto_1
    if-eqz v1, :cond_1

    :try_start_3
    invoke-virtual {v1}, Ljava/io/FileInputStream;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_3

    :catchall_3
    :cond_1
    return-object v0
.end method

.method private static rebuildOriginWithManifest(Landroid/content/Context;Ljava/io/File;Ljava/lang/String;Ljava/util/HashMap;)V
    .locals 3
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "(",
            "Landroid/content/Context;",
            "Ljava/io/File;",
            "Ljava/lang/String;",
            "Ljava/util/HashMap<",
            "Ljava/lang/String;",
            "[B>;)V"
        }
    .end annotation

    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    invoke-static {p1}, Lcom/nc/uncheck/SigFix;->extractApkSigningBlock(Ljava/io/File;)[B

    move-result-object p0

    const-string v0, ".apk"

    invoke-virtual {p1}, Ljava/io/File;->getParentFile()Ljava/io/File;

    move-result-object v1

    const-string v2, ".sigfix-m0-"

    invoke-static {v2, v0, v1}, Ljava/io/File;->createTempFile(Ljava/lang/String;Ljava/lang/String;Ljava/io/File;)Ljava/io/File;

    move-result-object v0

    :try_start_0
    invoke-static {p1, v0, p3}, Lcom/nc/uncheck/SigFix;->rebuildZipWithManifest(Ljava/io/File;Ljava/io/File;Ljava/util/HashMap;)V

    if-eqz p0, :cond_0

    array-length p3, p0

    if-lez p3, :cond_0

    invoke-static {v0, p0}, Lcom/nc/uncheck/SigFix;->injectApkSigningBlock(Ljava/io/File;[B)V

    :cond_0
    invoke-static {p2, v0}, Lcom/nc/uncheck/SigFix;->alignOriginMetadata(Ljava/lang/String;Ljava/io/File;)V

    invoke-static {v0, p1}, Lcom/nc/uncheck/SigFix;->atomicReplace(Ljava/io/File;Ljava/io/File;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    return-void

    :catchall_0
    move-exception p0

    if-eqz v0, :cond_1

    invoke-virtual {v0}, Ljava/io/File;->exists()Z

    move-result p1

    if-eqz p1, :cond_1

    invoke-virtual {v0}, Ljava/io/File;->delete()Z

    :cond_1
    throw p0
.end method

.method private static rebuildZipWithManifest(Ljava/io/File;Ljava/io/File;Ljava/util/HashMap;)V
    .locals 13
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "(",
            "Ljava/io/File;",
            "Ljava/io/File;",
            "Ljava/util/HashMap<",
            "Ljava/lang/String;",
            "[B>;)V"
        }
    .end annotation

    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    new-instance v0, Ljava/util/zip/ZipFile;

    invoke-direct {v0, p0}, Ljava/util/zip/ZipFile;-><init>(Ljava/io/File;)V

    const/4 p0, 0x0

    :try_start_0
    new-instance v1, Lcom/nc/uncheck/SigFix$CountingOutputStream;

    new-instance v2, Ljava/io/FileOutputStream;

    invoke-direct {v2, p1}, Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V

    invoke-direct {v1, v2}, Lcom/nc/uncheck/SigFix$CountingOutputStream;-><init>(Ljava/io/OutputStream;)V

    new-instance p1, Ljava/util/zip/ZipOutputStream;

    invoke-direct {p1, v1}, Ljava/util/zip/ZipOutputStream;-><init>(Ljava/io/OutputStream;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_3

    :try_start_1
    invoke-virtual {v0}, Ljava/util/zip/ZipFile;->entries()Ljava/util/Enumeration;

    move-result-object p0

    :goto_0
    invoke-interface {p0}, Ljava/util/Enumeration;->hasMoreElements()Z

    move-result v2

    if-eqz v2, :cond_8

    invoke-interface {p0}, Ljava/util/Enumeration;->nextElement()Ljava/lang/Object;

    move-result-object v2

    check-cast v2, Ljava/util/zip/ZipEntry;

    invoke-virtual {v2}, Ljava/util/zip/ZipEntry;->getName()Ljava/lang/String;

    move-result-object v3

    invoke-virtual {p2, v3}, Ljava/util/HashMap;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v4

    check-cast v4, [B

    const/4 v5, 0x0

    if-eqz v4, :cond_0

    goto :goto_2

    :cond_0
    invoke-virtual {v0, v2}, Ljava/util/zip/ZipFile;->getInputStream(Ljava/util/zip/ZipEntry;)Ljava/io/InputStream;

    move-result-object v4
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_2

    :try_start_2
    new-instance v6, Ljava/io/ByteArrayOutputStream;

    invoke-direct {v6}, Ljava/io/ByteArrayOutputStream;-><init>()V

    const/16 v7, 0x2000

    new-array v7, v7, [B

    :goto_1
    invoke-virtual {v4, v7}, Ljava/io/InputStream;->read([B)I

    move-result v8

    if-lez v8, :cond_1

    invoke-virtual {v6, v7, v5, v8}, Ljava/io/ByteArrayOutputStream;->write([BII)V

    goto :goto_1

    :cond_1
    invoke-virtual {v6}, Ljava/io/ByteArrayOutputStream;->toByteArray()[B

    move-result-object v6
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    :try_start_3
    invoke-virtual {v4}, Ljava/io/InputStream;->close()V

    move-object v4, v6

    :goto_2
    new-instance v6, Ljava/util/zip/ZipEntry;

    invoke-direct {v6, v3}, Ljava/util/zip/ZipEntry;-><init>(Ljava/lang/String;)V

    invoke-virtual {v2}, Ljava/util/zip/ZipEntry;->getTime()J

    move-result-wide v7

    const-wide/16 v9, 0x0

    cmp-long v11, v7, v9

    if-lez v11, :cond_2

    invoke-virtual {v2}, Ljava/util/zip/ZipEntry;->getTime()J

    move-result-wide v7

    invoke-virtual {v6, v7, v8}, Ljava/util/zip/ZipEntry;->setTime(J)V

    :cond_2
    invoke-virtual {v2}, Ljava/util/zip/ZipEntry;->isDirectory()Z

    move-result v7

    if-eqz v7, :cond_3

    invoke-virtual {v6, v5}, Ljava/util/zip/ZipEntry;->setMethod(I)V

    invoke-virtual {v6, v9, v10}, Ljava/util/zip/ZipEntry;->setSize(J)V

    invoke-virtual {v6, v9, v10}, Ljava/util/zip/ZipEntry;->setCompressedSize(J)V

    invoke-virtual {v6, v9, v10}, Ljava/util/zip/ZipEntry;->setCrc(J)V

    invoke-virtual {p1, v6}, Ljava/util/zip/ZipOutputStream;->putNextEntry(Ljava/util/zip/ZipEntry;)V

    invoke-virtual {p1}, Ljava/util/zip/ZipOutputStream;->closeEntry()V

    goto :goto_0

    :cond_3
    invoke-virtual {v2}, Ljava/util/zip/ZipEntry;->getMethod()I

    move-result v2

    if-nez v2, :cond_6

    invoke-virtual {v6, v5}, Ljava/util/zip/ZipEntry;->setMethod(I)V

    array-length v2, v4

    int-to-long v7, v2

    invoke-virtual {v6, v7, v8}, Ljava/util/zip/ZipEntry;->setSize(J)V

    array-length v2, v4

    int-to-long v7, v2

    invoke-virtual {v6, v7, v8}, Ljava/util/zip/ZipEntry;->setCompressedSize(J)V

    invoke-static {v4}, Lcom/nc/uncheck/SigFix;->crc32([B)J

    move-result-wide v7

    invoke-virtual {v6, v7, v8}, Ljava/util/zip/ZipEntry;->setCrc(J)V

    const-string v2, ".so"

    invoke-virtual {v3, v2}, Ljava/lang/String;->endsWith(Ljava/lang/String;)Z

    move-result v2

    const/4 v7, 0x4

    if-eqz v2, :cond_4

    const/16 v2, 0x1000

    goto :goto_3

    :cond_4
    const-string v2, "resources.arsc"

    invoke-virtual {v3, v2}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    const/4 v2, 0x4

    :goto_3
    iget-wide v8, v1, Lcom/nc/uncheck/SigFix$CountingOutputStream;->count:J

    const-wide/16 v10, 0x1e

    add-long/2addr v8, v10

    const-string v10, "UTF-8"

    invoke-virtual {v3, v10}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B

    move-result-object v3

    array-length v3, v3

    int-to-long v10, v3

    add-long/2addr v8, v10

    int-to-long v10, v2

    rem-long/2addr v8, v10

    sub-long v8, v10, v8

    rem-long/2addr v8, v10

    long-to-int v3, v8

    if-lez v3, :cond_7

    if-ge v3, v7, :cond_5

    add-int/2addr v3, v2

    :cond_5
    new-array v2, v3, [B

    aput-byte v5, v2, v5

    const/4 v7, 0x1

    aput-byte v5, v2, v7

    add-int/lit8 v3, v3, -0x4

    and-int/lit16 v5, v3, 0xff

    int-to-byte v5, v5

    const/4 v7, 0x2

    aput-byte v5, v2, v7

    shr-int/lit8 v3, v3, 0x8

    and-int/lit16 v3, v3, 0xff

    int-to-byte v3, v3

    const/4 v5, 0x3

    aput-byte v3, v2, v5

    invoke-virtual {v6, v2}, Ljava/util/zip/ZipEntry;->setExtra([B)V

    goto :goto_4

    :cond_6
    const/16 v2, 0x8

    invoke-virtual {v6, v2}, Ljava/util/zip/ZipEntry;->setMethod(I)V

    :cond_7
    :goto_4
    invoke-virtual {p1, v6}, Ljava/util/zip/ZipOutputStream;->putNextEntry(Ljava/util/zip/ZipEntry;)V

    invoke-virtual {p1, v4}, Ljava/util/zip/ZipOutputStream;->write([B)V

    invoke-virtual {p1}, Ljava/util/zip/ZipOutputStream;->closeEntry()V

    goto/16 :goto_0

    :catchall_0
    move-exception p0

    invoke-virtual {v4}, Ljava/io/InputStream;->close()V

    throw p0

    :cond_8
    invoke-virtual {p1}, Ljava/util/zip/ZipOutputStream;->finish()V

    invoke-virtual {p1}, Ljava/util/zip/ZipOutputStream;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_2

    :try_start_4
    invoke-virtual {v0}, Ljava/util/zip/ZipFile;->close()V
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_1

    :catchall_1
    return-void

    :catchall_2
    move-exception p0

    goto :goto_5

    :catchall_3
    move-exception p1

    move-object v12, p1

    move-object p1, p0

    move-object p0, v12

    :goto_5
    if-eqz p1, :cond_9

    :try_start_5
    invoke-virtual {p1}, Ljava/util/zip/ZipOutputStream;->close()V
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_4

    :catchall_4
    :cond_9
    :try_start_6
    invoke-virtual {v0}, Ljava/util/zip/ZipFile;->close()V
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_5

    :catchall_5
    throw p0
.end method

.method private static resolveApkPath(Landroid/content/Context;)Ljava/lang/String;
    .locals 4

    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationInfo()Landroid/content/pm/ApplicationInfo;

    move-result-object v0

    iget-object v0, v0, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    if-eqz v0, :cond_0

    const-string v1, ".apk"

    invoke-virtual {v0, v1}, Ljava/lang/String;->endsWith(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_0

    new-instance v1, Ljava/io/File;

    invoke-direct {v1, v0}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    invoke-virtual {v1}, Ljava/io/File;->isFile()Z

    move-result v1
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    if-eqz v1, :cond_0

    return-object v0

    :catchall_0
    :cond_0
    const/4 v0, 0x0

    :try_start_1
    invoke-virtual {p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;

    move-result-object p0

    new-instance v1, Ljava/io/BufferedReader;

    new-instance v2, Ljava/io/FileReader;

    const-string v3, "/proc/self/maps"

    invoke-direct {v2, v3}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v1, v2}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_3

    :cond_1
    :goto_0
    :try_start_2
    invoke-virtual {v1}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v2

    if-eqz v2, :cond_3

    const-string v3, "\\s+"

    invoke-virtual {v2, v3}, Ljava/lang/String;->split(Ljava/lang/String;)[Ljava/lang/String;

    move-result-object v2

    array-length v3, v2

    if-nez v3, :cond_2

    goto :goto_0

    :cond_2
    array-length v3, v2

    add-int/lit8 v3, v3, -0x1

    aget-object v2, v2, v3

    const-string v3, "/data/app/"

    invoke-virtual {v2, v3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z

    move-result v3

    if-eqz v3, :cond_1

    const-string v3, "/base.apk"

    invoke-virtual {v2, v3}, Ljava/lang/String;->endsWith(Ljava/lang/String;)Z

    move-result v3

    if-eqz v3, :cond_1

    invoke-virtual {v2, p0}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_2

    if-eqz v3, :cond_1

    :try_start_3
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    :catchall_1
    return-object v2

    :cond_3
    :goto_1
    :try_start_4
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_4

    goto :goto_3

    :catchall_2
    nop

    goto :goto_2

    :catchall_3
    nop

    move-object v1, v0

    :goto_2
    if-eqz v1, :cond_4

    goto :goto_1

    :catchall_4
    :cond_4
    :goto_3
    return-object v0
.end method

.method public static swapApplicationIdentity(Landroid/content/Context;Landroid/app/Application;Landroid/app/Application;)Z
    .locals 8

    sget-object v0, Lcom/nc/uncheck/SigFix;->sPayloadImpl:Ljava/lang/Class;

    const/4 v1, 0x0

    if-nez v0, :cond_0

    return v1

    :cond_0
    :try_start_0
    const-string v2, "swapApplicationIdentity"

    const/4 v3, 0x3

    new-array v4, v3, [Ljava/lang/Class;

    const-class v5, Landroid/content/Context;

    aput-object v5, v4, v1

    const-class v5, Landroid/app/Application;

    const/4 v6, 0x1

    aput-object v5, v4, v6

    const/4 v7, 0x2

    aput-object v5, v4, v7

    invoke-virtual {v0, v2, v4}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    invoke-virtual {v0, v6}, Ljava/lang/reflect/Method;->setAccessible(Z)V

    new-array v2, v3, [Ljava/lang/Object;

    aput-object p0, v2, v1

    aput-object p1, v2, v6

    aput-object p2, v2, v7

    const/4 p0, 0x0

    invoke-virtual {v0, p0, v2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object p0

    sget-object p1, Ljava/lang/Boolean;->TRUE:Ljava/lang/Boolean;

    invoke-virtual {p1, p0}, Ljava/lang/Boolean;->equals(Ljava/lang/Object;)Z

    move-result p0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    return p0

    :catchall_0
    move-exception p0

    const-string p1, "SigFix"

    const-string p2, "\u5e73\u53f0\u57df swapApplicationIdentity \u8c03\u7528\u5931\u8d25"

    invoke-static {p1, p2, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    return v1
.end method

.method private static writeMarkerAtomic(Ljava/io/File;J)V
    .locals 0
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/Throwable;
        }
    .end annotation

    invoke-static {p1, p2}, Ljava/lang/Long;->toString(J)Ljava/lang/String;

    move-result-object p1

    const-string p2, "UTF-8"

    invoke-virtual {p1, p2}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B

    move-result-object p1

    const-string p2, ".sigfix-mk-"

    invoke-static {p0, p1, p2}, Lcom/nc/uncheck/SigFixAtomic;->writeBytesAtomic(Ljava/io/File;[BLjava/lang/String;)V

    return-void
.end method
