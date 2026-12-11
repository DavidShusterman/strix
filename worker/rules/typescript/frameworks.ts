import { Component } from "@angular/core";
import { DomSanitizer, SafeHtml } from "@angular/platform-browser";
import { Repository } from "typeorm";

@Component({ selector: "app-bio", template: `<div [innerHTML]="bio"></div>` })
export class BioComponent {
  bio: SafeHtml;
  constructor(private sanitizer: DomSanitizer, private repo: Repository<User>) {}

  render(userBio: string, videoId: string) {
    // ruleid: 8200.typescript.angular-bypass-security-trust
    this.bio = this.sanitizer.bypassSecurityTrustHtml(userBio);
    // ruleid: 8200.typescript.angular-bypass-security-trust
    const url = this.sanitizer.bypassSecurityTrustResourceUrl("https://video.example.com/" + videoId);
    // ok: 8200.typescript.angular-bypass-security-trust
    const logo = this.sanitizer.bypassSecurityTrustHtml("<svg></svg>");
    // ok: 8200.typescript.angular-bypass-security-trust
    const clean = this.sanitizer.sanitize(1, userBio);
  }

  async find(name: string, sort: string, minAge: number) {
    // ruleid: 8200.typescript.typeorm-query-builder-interpolation
    const a = await this.repo.createQueryBuilder("user").where(`user.name = '${name}'`).getMany();
    // ruleid: 8200.typescript.typeorm-query-builder-interpolation
    const b = await this.repo.createQueryBuilder("user").where("user.active = true").andWhere("user.age > " + minAge).getMany();
    // ruleid: 8200.typescript.typeorm-query-builder-interpolation
    const c = await this.repo.createQueryBuilder("user").orderBy(`user.${sort}`).getMany();
    // ok: 8200.typescript.typeorm-query-builder-interpolation
    const d = await this.repo.createQueryBuilder("user").where("user.name = :name", { name }).getMany();
    // ok: 8200.typescript.typeorm-query-builder-interpolation
    const e = await this.repo.createQueryBuilder("user").where("user.active = true").orderBy("user.id").getMany();
    // ok: 8200.typescript.typeorm-query-builder-interpolation
    const f = items.filter((i) => i.name === name).map((i) => `${i.id}`);
  }
}
