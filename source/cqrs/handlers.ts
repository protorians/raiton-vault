import {CommandHandler, QueryHandler} from "raiton/cqrs"
import {Hookable} from "raiton/framework"
import {VaultRuntime} from "../kernel.ts"
import type {AuditAction, KeyAlgorithm, KeyStatus, KeyUsage, VaultActor} from "../types.ts"
import * as C from "./contracts.ts"

function kernel() {
  return VaultRuntime.require()
}

function actorOf(payload: Record<string, any>): VaultActor {
  return {
    actorId: payload.actorId,
    tenantId: payload.tenantId,
    correlationId: payload.correlationId,
  }
}

@Hookable()
@CommandHandler(C.GenerateKeyCommand)
export class GenerateKeyHandler {
  async handle(message: any) {
    return kernel().keys.generate({
      alias: message.payload.alias,
      tenantId: message.payload.tenantId,
      usage: message.payload.usage as KeyUsage | undefined,
      algorithm: message.payload.algorithm as KeyAlgorithm | undefined,
      ownerId: message.payload.ownerId,
      rotation: message.payload.rotation,
      metadata: message.payload.metadata,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.RotateKeyCommand)
export class RotateKeyHandler {
  async handle(message: any) {
    return kernel().keys.rotate({
      key: message.payload.key,
      tenantId: message.payload.tenantId,
      reason: message.payload.reason,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.DestroyKeyCommand)
export class DestroyKeyHandler {
  async handle(message: any) {
    return kernel().keys.destroy({
      key: message.payload.key,
      tenantId: message.payload.tenantId,
      reason: message.payload.reason,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@QueryHandler(C.GetKeyQuery)
export class GetKeyHandler {
  async handle(message: any) {
    return kernel().keys.get(message.payload.key, message.payload.tenantId)
  }
}

@Hookable()
@QueryHandler(C.ListKeysQuery)
export class ListKeysHandler {
  async handle(message: any) {
    return kernel().keys.list({
      tenantId: message.payload.tenantId,
      usage: message.payload.usage as KeyUsage | undefined,
      status: message.payload.status as KeyStatus | undefined,
      alias: message.payload.alias,
    })
  }
}

@Hookable()
@CommandHandler(C.EncryptCommand)
export class EncryptHandler {
  async handle(message: any) {
    return kernel().envelope.encrypt({
      plaintext: message.payload.plaintext,
      key: message.payload.key,
      tenantId: message.payload.tenantId,
      aad: message.payload.aad,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.DecryptCommand)
export class DecryptHandler {
  async handle(message: any) {
    const plaintext = await kernel().envelope.decrypt({
      envelope: message.payload.envelope,
      tenantId: message.payload.tenantId,
      aad: message.payload.aad,
      actor: actorOf(message.payload),
    })
    return {plaintext}
  }
}

@Hookable()
@CommandHandler(C.PqcGenerateKeyCommand)
export class PqcGenerateKeyHandler {
  async handle(message: any) {
    return kernel().pqc.generateKey({
      alias: message.payload.alias,
      usage: message.payload.usage as "kem" | "signature" | undefined,
      algorithm: message.payload.algorithm as KeyAlgorithm | undefined,
      tenantId: message.payload.tenantId,
      ownerId: message.payload.ownerId,
      metadata: message.payload.metadata,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.PqcEncryptCommand)
export class PqcEncryptHandler {
  async handle(message: any) {
    return kernel().pqc.encrypt({
      plaintext: message.payload.plaintext,
      key: message.payload.key,
      scheme: message.payload.scheme,
      tenantId: message.payload.tenantId,
      aad: message.payload.aad,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.PqcDecryptCommand)
export class PqcDecryptHandler {
  async handle(message: any) {
    const plaintext = await kernel().pqc.decrypt({
      envelope: message.payload.envelope,
      tenantId: message.payload.tenantId,
      aad: message.payload.aad,
      actor: actorOf(message.payload),
    })
    return {plaintext}
  }
}

@Hookable()
@CommandHandler(C.PqcSignCommand)
export class PqcSignHandler {
  async handle(message: any) {
    return kernel().pqc.sign({
      data: message.payload.data,
      key: message.payload.key,
      algorithm: message.payload.algorithm,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.PqcVerifyCommand)
export class PqcVerifyHandler {
  async handle(message: any) {
    const valid = await kernel().pqc.verify({
      data: message.payload.data,
      signature: message.payload.signature,
      key: message.payload.key,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
    return {valid}
  }
}

@Hookable()
@QueryHandler(C.PqcExportPublicKeyQuery)
export class PqcExportPublicKeyHandler {
  async handle(message: any) {
    return kernel().pqc.exportPublicKey({
      key: message.payload.key,
      version: message.payload.version,
      tenantId: message.payload.tenantId,
    })
  }
}

@Hookable()
@QueryHandler(C.PqcHealthQuery)
export class PqcHealthHandler {
  async handle() {
    return kernel().pqc.health()
  }
}

@Hookable()
@QueryHandler(C.ListAuditQuery)
export class ListAuditHandler {
  async handle(message: any) {
    return kernel().audit.list({
      tenantId: message.payload.tenantId,
      actorId: message.payload.actorId,
      action: message.payload.action as AuditAction | undefined,
      resourceId: message.payload.resourceId,
      since: message.payload.since,
      limit: message.payload.limit,
    })
  }
}

@Hookable()
@QueryHandler(C.VaultHealthQuery)
export class VaultHealthHandler {
  async handle() {
    return kernel().health()
  }
}
