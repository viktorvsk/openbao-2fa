package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/viktorvsk/openbao-2fa/internal/backup"
)

func runBackup(ctx context.Context, args []string) error {
	if len(args) == 0 {
		printBackupUsage()
		return errors.New("missing backup subcommand")
	}

	switch args[0] {
	case "keygen":
		return runBackupKeygen(args[1:])
	case "export":
		return runBackupExport(ctx, args[1:])
	case "restore":
		return runBackupRestore(ctx, args[1:])
	case "snapshot":
		return runBackupSnapshot(ctx, args[1:])
	case "snapshot-restore":
		return runBackupSnapshotRestore(ctx, args[1:])
	case "-h", "--help", "help":
		printBackupUsage()
		return nil
	default:
		printBackupUsage()
		return fmt.Errorf("unknown backup subcommand %q", args[0])
	}
}

func printBackupUsage() {
	fmt.Fprint(os.Stderr, `scrt backup — Asymmetric (X25519 + AES-256-GCM) encrypted backup & restore

Usage:
  scrt backup keygen           Generate a backup public/private keypair (store private key offline!)
  scrt backup export           Export all KV v2 secrets (+ scrt policies/entities) encrypted with public key
  scrt backup restore          Decrypt and restore a logical KV v2 backup using your private key
  scrt backup snapshot         Export full OpenBao Raft database snapshot encrypted with public key
  scrt backup snapshot-restore Decrypt and force-restore a Raft snapshot using your private key
`)
}

func runBackupKeygen(args []string) error {
	fs := flag.NewFlagSet("backup keygen", flag.ContinueOnError)
	outKey := fs.String("out-key", "", "Optional path to write the private key (0600 permissions)")
	outPub := fs.String("out-pub", "", "Optional path to write the public key (0644 permissions)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	kp, err := backup.GenerateKeyPair()
	if err != nil {
		return err
	}

	if *outKey != "" {
		if err := os.MkdirAll(filepath.Dir(*outKey), 0o700); err != nil {
			return err
		}
		content := fmt.Sprintf("# scrt backup PRIVATE key — store separately and securely (created %s)\n# Public key: %s\n%s\n",
			time.Now().UTC().Format(time.RFC3339), kp.PublicKey, kp.PrivateKey)
		if err := os.WriteFile(*outKey, []byte(content), 0o600); err != nil {
			return err
		}
		_ = os.Chmod(*outKey, 0o600)
	}
	if *outPub != "" {
		if err := os.MkdirAll(filepath.Dir(*outPub), 0o700); err != nil {
			return err
		}
		content := fmt.Sprintf("# scrt backup PUBLIC key — safe to keep on machines that take backups\n%s\n", kp.PublicKey)
		if err := os.WriteFile(*outPub, []byte(content), 0o644); err != nil {
			return err
		}
	}

	fmt.Printf("✅ Generated X25519 backup keypair\n")
	fmt.Printf("   Public Key (encrypt backups) : %s\n", kp.PublicKey)
	if *outKey != "" {
		fmt.Printf("   Private Key saved (0600)     : %s\n", *outKey)
	} else {
		fmt.Printf("   Private Key (KEEP SECRET!)   : %s\n", kp.PrivateKey)
	}
	if *outPub != "" {
		fmt.Printf("   Public Key saved             : %s\n", *outPub)
	}
	return nil
}

func runBackupExport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("backup export", flag.ContinueOnError)
	baoAddr := fs.String("bao-addr", envOrDefault("BAO_ADDR", "http://127.0.0.1:8200"), "OpenBao or scrt server URL")
	token := fs.String("token", firstNonEmpty(os.Getenv("BAO_ADMIN_TOKEN"), os.Getenv("BAO_TOKEN"), os.Getenv("BAO_ROOT_TOKEN")), "OpenBao token (KV-admin or admin/root)")
	pubRaw := fs.String("pub", os.Getenv("SCRT_BACKUP_PUBLIC_KEY"), "Recipient public key (scrtpub1_... or path to file)")
	kvMount := fs.String("kv-mount", envOrDefault("BAO_KV_MOUNT", "secret"), "KV v2 mount path")
	includePolicies := fs.Bool("include-policies", true, "Also export scrt-scope-* policies and custom Identity entities")
	outPath := fs.String("out", "", "Output .scrtbak file path (defaults to scrt-kv-<timestamp>.scrtbak)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	pubKey, err := backup.ResolveKeyMaterial(*pubRaw)
	if err != nil {
		return fmt.Errorf("--pub (or SCRT_BACKUP_PUBLIC_KEY): %w", err)
	}
	if *outPath == "" {
		*outPath = fmt.Sprintf("scrt-kv-%s.scrtbak", time.Now().UTC().Format("20060102-150405Z"))
	}

	dump, summary, err := backup.ExportLogical(ctx, *baoAddr, *token, backup.ExportOptions{
		KVMount:         *kvMount,
		IncludePolicies: *includePolicies,
	})
	if err != nil {
		return err
	}

	plain, err := json.Marshal(dump)
	if err != nil {
		return err
	}
	encrypted, err := backup.Encrypt(backup.KindKVLogical, pubKey, plain)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o700); err != nil && filepath.Dir(*outPath) != "." {
		return err
	}
	if err := os.WriteFile(*outPath, encrypted, 0o600); err != nil {
		return err
	}

	fmt.Printf("✅ Encrypted KV v2 backup written to %s (%d bytes)\n", *outPath, len(encrypted))
	fmt.Printf("   Mount    : %s/\n", summary.KVMount)
	fmt.Printf("   Secrets  : %d\n", len(summary.SecretPaths))
	fmt.Printf("   Policies : %d\n", len(summary.PolicyNames))
	fmt.Printf("   Entities : %d\n", len(summary.EntityNames))
	fmt.Printf("   PubKey   : %s\n", pubKey)
	return nil
}

func runBackupRestore(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("backup restore", flag.ContinueOnError)
	baoAddr := fs.String("bao-addr", envOrDefault("BAO_ADDR", "http://127.0.0.1:8200"), "Target OpenBao or scrt server URL")
	token := fs.String("token", firstNonEmpty(os.Getenv("BAO_ADMIN_TOKEN"), os.Getenv("BAO_TOKEN"), os.Getenv("BAO_ROOT_TOKEN")), "Target OpenBao token (admin/root or KV-admin)")
	keyRaw := fs.String("key", os.Getenv("SCRT_BACKUP_PRIVATE_KEY"), "Backup private key (scrtkey1_... or path to file)")
	kvMount := fs.String("kv-mount", "", "Optional override KV v2 mount path (defaults to mount stored in backup)")
	includePolicies := fs.Bool("include-policies", true, "Restore scrt-scope-* policies and custom Identity entities")
	dryRun := fs.Bool("dry-run", false, "Decrypt and verify backup contents without writing to OpenBao")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: scrt backup restore --key <scrtkey1_...|path> [--dry-run] <backup.scrtbak>")
	}

	privKey, err := backup.ResolveKeyMaterial(*keyRaw)
	if err != nil {
		return fmt.Errorf("--key (or SCRT_BACKUP_PRIVATE_KEY): %w", err)
	}
	rawFile, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}

	kind, plain, env, err := backup.Decrypt(privKey, rawFile)
	if err != nil {
		return err
	}
	if kind != backup.KindKVLogical {
		return fmt.Errorf("backup file has kind %q (use 'scrt backup snapshot-restore' for raft snapshots)", kind)
	}

	var dump backup.LogicalDump
	if err := json.Unmarshal(plain, &dump); err != nil {
		return fmt.Errorf("decode decrypted logical backup: %w", err)
	}

	summary, err := backup.RestoreLogical(ctx, *baoAddr, *token, &dump, backup.RestoreOptions{
		KVMount:         *kvMount,
		IncludePolicies: *includePolicies,
		DryRun:          *dryRun,
	})
	if err != nil {
		return err
	}

	verb := "Restored"
	if *dryRun {
		verb = "Verified (dry-run)"
	}
	fmt.Printf("✅ %s encrypted KV v2 backup (created %s)\n", verb, env.CreatedAt.Format(time.RFC3339))
	fmt.Printf("   Mount    : %s/\n", summary.KVMount)
	fmt.Printf("   Secrets  : %d\n", len(summary.SecretPaths))
	if len(summary.SecretPaths) > 0 {
		for _, p := range summary.SecretPaths {
			fmt.Printf("     - %s\n", p)
		}
	}
	fmt.Printf("   Policies : %d (%s)\n", len(summary.PolicyNames), strings.Join(summary.PolicyNames, ", "))
	fmt.Printf("   Entities : %d (%s)\n", len(summary.EntityNames), strings.Join(summary.EntityNames, ", "))
	return nil
}

func runBackupSnapshot(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("backup snapshot", flag.ContinueOnError)
	baoAddr := fs.String("bao-addr", envOrDefault("BAO_ADDR", "http://127.0.0.1:8200"), "OpenBao or scrt server URL")
	token := fs.String("token", firstNonEmpty(os.Getenv("BAO_ADMIN_TOKEN"), os.Getenv("BAO_TOKEN"), os.Getenv("BAO_ROOT_TOKEN")), "OpenBao admin/root token with sys/storage/raft/snapshot read")
	pubRaw := fs.String("pub", os.Getenv("SCRT_BACKUP_PUBLIC_KEY"), "Recipient public key (scrtpub1_... or path to file)")
	outPath := fs.String("out", "", "Output .scrtbak file path (defaults to scrt-raft-<timestamp>.scrtbak)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	pubKey, err := backup.ResolveKeyMaterial(*pubRaw)
	if err != nil {
		return fmt.Errorf("--pub (or SCRT_BACKUP_PUBLIC_KEY): %w", err)
	}
	if *outPath == "" {
		*outPath = fmt.Sprintf("scrt-raft-%s.scrtbak", time.Now().UTC().Format("20060102-150405Z"))
	}

	snap, err := backup.ExportRaftSnapshot(ctx, *baoAddr, *token)
	if err != nil {
		return err
	}
	encrypted, err := backup.Encrypt(backup.KindRaftSnapshot, pubKey, snap)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o700); err != nil && filepath.Dir(*outPath) != "." {
		return err
	}
	if err := os.WriteFile(*outPath, encrypted, 0o600); err != nil {
		return err
	}

	fmt.Printf("✅ Encrypted OpenBao Raft database snapshot written to %s (%d raw bytes -> %d encrypted bytes)\n",
		*outPath, len(snap), len(encrypted))
	fmt.Printf("   PubKey: %s\n", pubKey)
	return nil
}

func runBackupSnapshotRestore(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("backup snapshot-restore", flag.ContinueOnError)
	baoAddr := fs.String("bao-addr", envOrDefault("BAO_ADDR", "http://127.0.0.1:8200"), "Target OpenBao or scrt server URL")
	token := fs.String("token", firstNonEmpty(os.Getenv("BAO_ADMIN_TOKEN"), os.Getenv("BAO_TOKEN"), os.Getenv("BAO_ROOT_TOKEN")), "Target OpenBao admin/root token")
	keyRaw := fs.String("key", os.Getenv("SCRT_BACKUP_PRIVATE_KEY"), "Backup private key (scrtkey1_... or path to file)")
	dryRun := fs.Bool("dry-run", false, "Decrypt and verify snapshot integrity without restoring")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: scrt backup snapshot-restore --key <scrtkey1_...|path> [--dry-run] <snapshot.scrtbak>")
	}

	privKey, err := backup.ResolveKeyMaterial(*keyRaw)
	if err != nil {
		return fmt.Errorf("--key (or SCRT_BACKUP_PRIVATE_KEY): %w", err)
	}
	rawFile, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}

	kind, snap, env, err := backup.Decrypt(privKey, rawFile)
	if err != nil {
		return err
	}
	if kind != backup.KindRaftSnapshot {
		return fmt.Errorf("backup file has kind %q (use 'scrt backup restore' for kv-logical backups)", kind)
	}

	if *dryRun {
		fmt.Printf("✅ Verified encrypted Raft snapshot (created %s, %d raw bytes)\n",
			env.CreatedAt.Format(time.RFC3339), len(snap))
		return nil
	}

	if err := backup.RestoreRaftSnapshot(ctx, *baoAddr, *token, snap); err != nil {
		return err
	}
	fmt.Printf("✅ Force-restored OpenBao Raft database snapshot (created %s, %d bytes)\n",
		env.CreatedAt.Format(time.RFC3339), len(snap))
	fmt.Printf("   Note: OpenBao uses the barrier/unseal keys from the snapshot; unseal with the snapshot's unseal keys if sealed.\n")
	return nil
}
