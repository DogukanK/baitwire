import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

@Injectable()
export class AuthService {
  constructor(private readonly config: ConfigService) {}

  secret(): string {
    return this.config.getOrThrow<string>('JWT_SECRET');
  }

  database(): string {
    return this.config.get('DATABASE_URL') ?? '';
  }

  pageSize(): number {
    return this.config.get<number>('pagination.size') ?? 20;
  }
}
