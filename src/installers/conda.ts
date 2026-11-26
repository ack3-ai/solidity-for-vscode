import * as vscode from 'vscode';
import * as fs from 'fs';
import type { IncomingMessage, OutgoingHttpHeaders } from 'http';
import * as https from 'https';
import * as path from 'path';
import { Transform } from 'stream';
import { pipeline } from 'stream/promises';
import * as tar from 'tar';
import * as crypto from 'crypto';
import { ExecaChildProcess, execaSync, execa } from 'execa';
import { compare, valid } from '@renovatebot/pep440';
import { Analytics, EventType } from '../Analytics';
import {
    Installer,
    WAKE_MIN_VERSION,
    WAKE_RECOMMENDED_VERSION,
    WAKE_MAX_VERSION,
    checkVersionStatus
} from './installerInterface';

const CONDA_DISTRIBUTION_BASE_URL = 'https://solidity-vscode-extension-releases.ack3.ai/';
const MANIFEST_FILENAME = 'manifest.json';

const SUPPORTED_SCHEMA_VERSION = 1;

// Archives are downloaded into a fresh owner-only folder inside global storage (never a
// shared or RAM-backed /tmp) and removed as soon as extraction finishes or fails. Folders
// left behind by a killed VS Code are swept on a later start once older than this.
const DOWNLOAD_DIR_PREFIX = '.conda-download-';
const STALE_DOWNLOAD_AGE_MS = 24 * 60 * 60 * 1000;

// One entry per (version, os, arch) in the signed manifest
interface ManifestEnvironment {
    version: string;
    os: string;
    arch: string;
    prerelease: boolean;
    path: string;
    // Absolute URL overriding `path`, if present
    url?: string;
    size: number;
    sha256: string;
}

interface Manifest {
    schemaVersion: number;
    generated?: string;
    environments: ManifestEnvironment[];
}

// Raised when `manifest.json.sig` does not verify against `manifest.json`. This is
// treated as *transient* (a torn manifest/signature pair briefly served by the CDN)
class ManifestSignatureError extends Error {
    constructor() {
        super('Manifest signature verification failed');
        this.name = 'ManifestSignatureError';
    }
}

// Raised when a downloaded archive does not match the size / SHA-256 pinned by the
// signed manifest
class ArchiveVerificationError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'ArchiveVerificationError';
    }
}

export class CondaInstaller implements Installer {
    private readonly publicKey: string;
    private readonly manifestUrl: string;
    private readonly markerFile: string;
    private readonly upgradeFile: string;
    private readonly activateCommand: string;
    private readonly shell: string;

    constructor(
        private readonly context: vscode.ExtensionContext,
        private readonly outputChannel: vscode.OutputChannel,
        private readonly analytics: Analytics,
        private readonly prerelease: boolean
    ) {
        // Manifest signing key: ECDSA P-256, DER-encoded signatures over the raw manifest bytes.
        // Pinned to that type so a swapped key file cannot silently change the algorithm.
        const pubkeyPath = context.asAbsolutePath('resources/conda_public_key.pem');
        this.publicKey = fs.readFileSync(pubkeyPath, 'utf8');
        const key = crypto.createPublicKey(this.publicKey);
        if (
            key.asymmetricKeyType !== 'ec' ||
            key.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
        ) {
            throw new Error('Unexpected Wake conda manifest key type (expected ECDSA P-256)');
        }
        this.manifestUrl = new URL(MANIFEST_FILENAME, CONDA_DISTRIBUTION_BASE_URL).toString();
        this.markerFile = path.join(context.globalStorageUri.fsPath, '.conda-version');
        this.upgradeFile = path.join(context.globalStorageUri.fsPath, '.conda-upgrade');

        if (process.platform === 'win32') {
            this.activateCommand =
                'set "PYTHONPATH=" && set "PYTHONHOME=" && set "PYTHONSTARTUP=" && set PYTHONNOUSERSITE=1 && "' +
                path.join(
                    context.globalStorageUri.fsPath,
                    'wake-conda',
                    'Scripts',
                    'activate.bat'
                ) +
                '"';
            this.shell = 'cmd.exe';
        } else {
            this.activateCommand =
                'unset PYTHONPATH && unset PYTHONHOME && unset PYTHONSTARTUP && export PYTHONNOUSERSITE=1 && . "' +
                path.join(context.globalStorageUri.fsPath, 'wake-conda', 'bin', 'activate') +
                '"';
            this.shell = '/bin/bash';
        }
    }

    /**
     * Resolve an HTTPS GET to a readable response, following redirects and
     * rejecting on any non-2xx status. Redirects are needed for GitHub-Releases
     * hosting where the absolute `url` field points at a redirecting endpoint.
     *
     * Only `https:` is accepted, for the initial URL and for every redirect hop.
     * Integrity comes from the manifest signature and archive hash, but a plaintext
     * hop would let anyone on the network path replay an old signed manifest.
     */
    private getResponse(
        urlStr: string,
        headers: OutgoingHttpHeaders = {},
        redirectsLeft = 5
    ): Promise<IncomingMessage> {
        return new Promise((resolve, reject) => {
            const url = new URL(urlStr);
            if (url.protocol !== 'https:') {
                reject(new Error(`Refusing to fetch non-HTTPS URL ${urlStr}`));
                return;
            }

            const req = https.get(url, { headers }, (res) => {
                const status = res.statusCode ?? 0;

                if (
                    [301, 302, 303, 307, 308].includes(status) &&
                    typeof res.headers.location === 'string'
                ) {
                    res.resume(); // drain so the socket can be reused
                    if (redirectsLeft <= 0) {
                        reject(new Error(`Too many redirects fetching ${urlStr}`));
                        return;
                    }
                    const next = new URL(res.headers.location, url).toString();
                    resolve(this.getResponse(next, headers, redirectsLeft - 1));
                    return;
                }

                if (status < 200 || status >= 300) {
                    res.resume();
                    reject(new Error(`Request to ${urlStr} failed with status ${status}`));
                    return;
                }

                resolve(res);
            });
            req.on('error', reject);
        });
    }

    /** Append a unique query param so the CDN edge is bypassed and the origin is hit. */
    private withCacheBust(urlStr: string): string {
        const u = new URL(urlStr);
        u.searchParams.set('_cb', Date.now().toString());
        return u.toString();
    }

    /** Fetch a (small) resource fully into memory. */
    private async httpGetBuffer(urlStr: string, cacheBust: boolean): Promise<Buffer> {
        const finalUrl = cacheBust ? this.withCacheBust(urlStr) : urlStr;
        const headers = cacheBust ? { 'Cache-Control': 'no-cache' } : {};
        const res = await this.getResponse(finalUrl, headers);

        return new Promise<Buffer>((resolve, reject) => {
            const chunks: Buffer[] = [];
            res.on('data', (chunk: Buffer) => chunks.push(chunk));
            res.on('end', () => resolve(Buffer.concat(chunks)));
            res.on('error', reject);
        });
    }

    /**
     * Stream an archive to `destination`, counting and hashing the bytes as they
     * arrive. Rejects as soon as the server sends more than the manifest's `size`,
     * and afterwards unless both size and SHA-256 match exactly, so tar only ever
     * sees bytes pinned by the signed manifest.
     */
    private async downloadVerified(
        urlStr: string,
        destination: string,
        env: ManifestEnvironment,
        onProgress: (receivedBytes: number) => void
    ): Promise<void> {
        const res = await this.getResponse(urlStr);
        const hash = crypto.createHash('sha256');
        let receivedBytes = 0;

        const meter = new Transform({
            transform(chunk: Buffer, _encoding, callback) {
                receivedBytes += chunk.length;
                if (receivedBytes > env.size) {
                    callback(
                        new ArchiveVerificationError('Archive is larger than the manifest says')
                    );
                    return;
                }
                hash.update(chunk);
                onProgress(receivedBytes);
                callback(null, chunk);
            }
        });

        // 'wx' refuses to open an existing file or follow a planted symlink; 0o600 keeps
        // the file owner-only. pipeline() closes the file on success and destroys every
        // stream on failure, so the caller can always delete it afterwards (Windows
        // cannot delete a file that is still open).
        await pipeline(res, meter, fs.createWriteStream(destination, { flags: 'wx', mode: 0o600 }));

        if (receivedBytes !== env.size) {
            throw new ArchiveVerificationError('Archive size does not match the manifest');
        }
        if (hash.digest('hex') !== env.sha256.toLowerCase()) {
            throw new ArchiveVerificationError(
                'Hash mismatch, the file may be corrupted or tampered with.'
            );
        }
    }

    private verifySignature(data: Buffer, signature: Buffer): boolean {
        const verify = crypto.createVerify('sha256');
        verify.update(data);
        verify.end();
        return verify.verify(this.publicKey, signature);
    }

    private static delay(ms: number): Promise<void> {
        return new Promise((resolve) => setTimeout(resolve, ms));
    }

    /**
     * Fetch and verify the signed manifest. The signature is checked over the
     * *raw downloaded bytes*, which are then parsed. A signature mismatch is
     * retried with cache-busting (to ride out a brief torn manifest/signature pair)
     * before finally being surfaced as a transient error.
     */
    private async fetchManifest(): Promise<Manifest> {
        const sigUrl = this.manifestUrl + '.sig';
        const attempts = 3;

        for (let attempt = 0; attempt < attempts; attempt++) {
            // First attempt uses the (cacheable) CDN copy; retries bypass the edge so
            // a torn pair reconverges immediately against strongly-consistent origin.
            const cacheBust = attempt > 0;

            const [manifestBytes, signatureBytes] = await Promise.all([
                this.httpGetBuffer(this.manifestUrl, cacheBust),
                this.httpGetBuffer(sigUrl, cacheBust)
            ]);

            if (this.verifySignature(manifestBytes, signatureBytes)) {
                const manifest = JSON.parse(manifestBytes.toString('utf8')) as Manifest;

                if (
                    typeof manifest.schemaVersion !== 'number' ||
                    !Array.isArray(manifest.environments)
                ) {
                    throw new Error('Malformed Wake conda manifest');
                }
                if (manifest.schemaVersion !== SUPPORTED_SCHEMA_VERSION) {
                    throw new Error(
                        `Unsupported Wake conda manifest schema version ${manifest.schemaVersion} (expected ${SUPPORTED_SCHEMA_VERSION})`
                    );
                }

                return manifest;
            }

            if (attempt < attempts - 1) {
                await CondaInstaller.delay(1500);
            }
        }

        throw new ManifestSignatureError();
    }

    /** Absolute URL for an archive: explicit `url` wins, else `path` relative to the manifest. */
    private resolveArchiveUrl(env: ManifestEnvironment): string {
        return env.url ?? new URL(env.path, this.manifestUrl).toString();
    }

    private isSelectableEnvironment(env: ManifestEnvironment, os: string, arch: string): boolean {
        return (
            typeof env.version === 'string' &&
            valid(env.version) !== null &&
            env.os === os &&
            env.arch === arch &&
            typeof env.sha256 === 'string' &&
            typeof env.size === 'number' &&
            (typeof env.path === 'string' || typeof env.url === 'string') &&
            (this.prerelease || env.prerelease !== true)
        );
    }

    /**
     * Fetch the manifest and pick the highest matching environment.
     * Throws on manifest fetch/verify failure; returns undefined only when the manifest
     * is valid but carries no entry for this os/arch (and prerelease preference).
     */
    private async resolveLatest(
        os: string,
        arch: string
    ): Promise<ManifestEnvironment | undefined> {
        const manifest = await this.fetchManifest();

        let latest: ManifestEnvironment | undefined = undefined;
        for (const env of manifest.environments) {
            if (!this.isSelectableEnvironment(env, os, arch)) {
                continue;
            }
            if (latest === undefined || compare(env.version, latest.version) > 0) {
                latest = env;
            }
        }
        return latest;
    }

    private async verifyAndExtractArchive(
        extractPath: string,
        env: ManifestEnvironment
    ): Promise<void> {
        const archiveUrl = this.resolveArchiveUrl(env);
        const archiveName = path.basename(new URL(archiveUrl).pathname);

        // Fresh, uniquely named, owner-only (0700) folder; always removed in `finally`.
        const storagePath = this.context.globalStorageUri.fsPath;
        fs.mkdirSync(storagePath, { recursive: true });
        const workDir = fs.mkdtempSync(path.join(storagePath, DOWNLOAD_DIR_PREFIX));
        const archivePath = path.join(workDir, 'archive.tar.gz');

        try {
            await vscode.window.withProgress(
                {
                    location: vscode.ProgressLocation.Notification,
                    title: `Downloading ${archiveName}`,
                    cancellable: false
                },
                async (progress) => {
                    let lastPercentage = 0;
                    await this.downloadVerified(archiveUrl, archivePath, env, (receivedBytes) => {
                        if (env.size <= 0) {
                            return;
                        }
                        const percentage = Math.floor((receivedBytes / env.size) * 100);
                        if (percentage > lastPercentage) {
                            progress.report({
                                increment: percentage - lastPercentage,
                                message: `${percentage}%`
                            });
                            lastPercentage = percentage;
                        }
                    });
                }
            );

            // Only bytes matching the signed manifest's size and SHA-256 get past this point.
            fs.rmSync(this.markerFile, { force: true });
            fs.rmSync(extractPath, { recursive: true, force: true });
            fs.mkdirSync(extractPath, { recursive: true });

            await vscode.window.withProgress(
                {
                    location: vscode.ProgressLocation.Notification,
                    title: `Extracting ${archiveName}`,
                    cancellable: false
                },
                async () => {
                    await tar.x({
                        file: archivePath,
                        cwd: extractPath,
                        // When running as root (common in dev containers), don't apply the
                        // uid/gid recorded in the archive; files belong to the current user.
                        preserveOwner: false
                    });
                }
            );
        } catch (error) {
            if (error instanceof ArchiveVerificationError) {
                // not awaited, so the download folder is removed without waiting for the
                // user to dismiss the notification
                vscode.window.showErrorMessage(
                    `Verification of ${archiveName} failed: ${error.message}`
                );
            }
            throw error;
        } finally {
            fs.rmSync(workDir, { recursive: true, force: true });
        }
    }

    /**
     * Remove download folders left behind when VS Code was killed mid-download. Recent
     * ones are kept because another VS Code window may be downloading into them.
     */
    private removeStaleDownloads(): void {
        const storagePath = this.context.globalStorageUri.fsPath;
        let entries: string[];
        try {
            entries = fs.readdirSync(storagePath);
        } catch (error) {
            return; // global storage does not exist yet
        }

        const cutoff = Date.now() - STALE_DOWNLOAD_AGE_MS;
        for (const entry of entries) {
            if (!entry.startsWith(DOWNLOAD_DIR_PREFIX)) {
                continue;
            }
            const dir = path.join(storagePath, entry);
            try {
                const stats = fs.lstatSync(dir);
                if (stats.isDirectory() && stats.mtimeMs < cutoff) {
                    fs.rmSync(dir, { recursive: true, force: true });
                }
            } catch (error) {}
        }
    }

    private async condaUnpack(): Promise<void> {
        await vscode.window.withProgress(
            {
                location: vscode.ProgressLocation.Notification,
                title: `Setting up conda environment`,
                cancellable: false
            },
            async () => {
                execaSync(`${this.activateCommand} && conda-unpack`, { shell: this.shell });
            }
        );
    }

    async setup(): Promise<void> {
        const extractPath = path.join(this.context.globalStorageUri.fsPath, 'wake-conda');
        const upgradePath = path.join(this.context.globalStorageUri.fsPath, 'wake-conda-upgrade');

        this.removeStaleDownloads();

        // finish upgrade if needed
        if (fs.existsSync(this.upgradeFile) && fs.existsSync(upgradePath)) {
            const upgradeVersion = fs.readFileSync(this.upgradeFile, 'utf8').trim();

            if (fs.existsSync(extractPath)) {
                fs.rmSync(extractPath, { recursive: true });
            }
            fs.renameSync(upgradePath, extractPath);

            await this.condaUnpack();

            fs.writeFileSync(this.markerFile, upgradeVersion);
            fs.rmSync(this.upgradeFile);
        }

        let platform: string;
        if (process.platform === 'win32') {
            platform = 'windows';
        } else if (process.platform === 'darwin') {
            platform = 'macos';
        } else if (process.platform === 'linux') {
            platform = 'linux';
        } else {
            await vscode.window.showErrorMessage(`Unsupported platform ${process.platform}`);
            throw new Error(`Unsupported platform ${process.platform}`);
        }

        let arch: string;
        if (platform === 'windows' && process.arch === 'arm64') {
            // take advantage of x64 emulation on Windows ARM
            arch = 'x64';
        } else {
            arch = process.arch;
        }

        const latestPromise = this.resolveLatest(platform, arch);

        let currentVersion: string | undefined = undefined;
        if (fs.existsSync(this.markerFile)) {
            try {
                currentVersion = fs.readFileSync(this.markerFile, 'utf8').trim();
            } catch (error) {}
        }

        if (currentVersion === undefined || compare(currentVersion, WAKE_MIN_VERSION) < 0) {
            if (currentVersion !== undefined) {
                vscode.window.showInformationMessage(
                    `The Wake conda environment in version ${currentVersion} installed but the minimal version is ${WAKE_MIN_VERSION}. Updating...`
                );
            }

            let latest: ManifestEnvironment | undefined;
            try {
                latest = await latestPromise;
            } catch (error) {
                this.analytics.logCrash(EventType.ERROR_CONDA_INSTALL, error);
                if (error instanceof ManifestSignatureError) {
                    await vscode.window.showErrorMessage(
                        'The Wake conda distribution is temporarily unavailable (manifest signature could not be verified). Please try again in a few minutes.'
                    );
                } else {
                    await vscode.window.showErrorMessage(
                        'Unable to download the Wake conda environment index. Please check your internet connection and try again.'
                    );
                }
                throw error;
            }

            // no conda environment available for this platform / architecture
            if (latest === undefined) {
                await vscode.window.showErrorMessage(
                    `Unable to find a Wake conda environment for platform ${process.platform} and architecture ${process.arch}. [Consider changing the installation method](command:workbench.action.openSettings?%22Tools-for-Solidity.Wake.installationMethod%22) to continue.`
                );
                throw new Error(
                    `No Wake conda environment found for platform ${process.platform} and architecture ${process.arch}`
                );
            }

            await this.verifyAndExtractArchive(extractPath, latest);
            await this.condaUnpack();
            fs.writeFileSync(this.markerFile, latest.version);

            this.analytics.setWakeVersion(latest.version);
            const wakeStatus = checkVersionStatus(
                latest.version,
                WAKE_MIN_VERSION,
                WAKE_RECOMMENDED_VERSION,
                WAKE_MAX_VERSION
            );
            this.analytics.setWakeVersionStatus(wakeStatus);

            return;
        } else {
            this.analytics.setWakeVersion(currentVersion);
            const wakeStatus = checkVersionStatus(
                currentVersion,
                WAKE_MIN_VERSION,
                WAKE_RECOMMENDED_VERSION,
                WAKE_MAX_VERSION
            );
            this.analytics.setWakeVersionStatus(wakeStatus);

            latestPromise
                .then((latest) => {
                    if (latest === undefined) {
                        return;
                    }

                    if (compare(currentVersion!, latest.version) >= 0) {
                        return;
                    }

                    // offer an update
                    const message = `A new Wake conda environment version is available. Would you like to update to version ${latest.version}?`;

                    vscode.window
                        .showInformationMessage(message, 'Yes', 'No')
                        .then(async (update) => {
                            if (update === 'Yes') {
                                await this.verifyAndExtractArchive(upgradePath, latest);
                                fs.writeFileSync(this.upgradeFile, latest.version);

                                await vscode.window
                                    .showInformationMessage(
                                        `The Wake conda environment will be updated to version ${latest.version} after restarting VS Code.`,
                                        'Restart Now'
                                    )
                                    .then((restart) => {
                                        if (restart === 'Restart Now') {
                                            vscode.commands.executeCommand(
                                                'workbench.action.reloadWindow'
                                            );
                                        }
                                    });
                            }
                            return update;
                        });
                })
                .catch((error) => {
                    // A working environment is already installed; a failed update check
                    // must not disrupt startup. Log it and stay on the current version.
                    this.analytics.logCrash(EventType.ERROR_CONDA_INSTALL, error);
                });
        }
    }

    private getCertifiPath(): string | undefined {
        try {
            return execaSync(
                `${this.activateCommand} && python -c "import certifi; print(certifi.where())"`,
                { shell: this.shell }
            ).stdout;
        } catch (error) {
            this.analytics.logCrash(EventType.ERROR_CERTIFI_PATH, error);
            return undefined;
        }
    }

    startWake(port: number): ExecaChildProcess {
        const env = { ...process.env, PYTHONIOENCODING: 'utf8' } as { [key: string]: string };

        try {
            let pythonPath = execaSync(
                `${this.activateCommand} && python -c "import sys; print(sys.executable)"`,
                { shell: this.shell }
            ).stdout;

            let correctPythonPath = undefined;
            let correctSysPath = undefined;

            if (process.platform === 'win32') {
                let expectedPythonPath = path.join(
                    this.context.globalStorageUri.fsPath,
                    'wake-conda',
                    'python.exe'
                );
                correctPythonPath =
                    path.normalize(pythonPath) === path.normalize(expectedPythonPath);
            } else {
                let expectedPythonPath = path.join(
                    this.context.globalStorageUri.fsPath,
                    'wake-conda',
                    'bin',
                    'python'
                );
                let expectedPython3Path = path.join(
                    this.context.globalStorageUri.fsPath,
                    'wake-conda',
                    'bin',
                    'python3'
                );
                correctPythonPath =
                    path.normalize(pythonPath) === path.normalize(expectedPythonPath) ||
                    path.normalize(pythonPath) === path.normalize(expectedPython3Path);
            }

            this.analytics.setCorrectPythonPath(correctPythonPath);

            // Check sys.path
            let sysPathOutput = execaSync(
                `${this.activateCommand} && python -c "import sys; print(';'.join(sys.path))"`,
                { shell: this.shell }
            ).stdout;
            let sysPathList = sysPathOutput.split(';');

            correctSysPath = sysPathList.every(
                (p) =>
                    p === '' ||
                    path
                        .normalize(p)
                        .startsWith(
                            path.normalize(
                                path.join(this.context.globalStorageUri.fsPath, 'wake-conda')
                            )
                        )
            );

            this.analytics.setCorrectSysPath(correctSysPath);
        } catch (error) {}

        let certifiPath = undefined;
        if (process.platform === 'darwin') {
            certifiPath = this.getCertifiPath();
        }

        if (certifiPath) {
            env.SSL_CERT_FILE = certifiPath;
            env.REQUESTS_CA_BUNDLE = certifiPath;
        }

        delete env.PYTHONPATH;
        delete env.PYTHONHOME;
        delete env.PYTHONSTARTUP;

        this.outputChannel.appendLine(
            `Running '${this.activateCommand} && wake lsp --port ${port}'`
        );
        return execa(`${this.activateCommand} && wake lsp --port ${port}`, {
            shell: this.shell,
            stdio: ['ignore', 'ignore', 'pipe'],
            env: env
        });
    }
}
